"""MCP server exposing the scanner and catalogue to AI assistants.

Two modes:

- Local (default, stdio): `audrex-scanner-mcp`. Adds `scan_directory` for folders on your machine.
  No network calls, no telemetry, no account.
- Remote (hosted, streamable HTTP): `audrex-scanner-mcp --http`. This is what runs at
  https://mcp.audrex.ai/mcp and what you add to Claude as a custom connector. It can scan
  public GitHub repositories by name; it can never read the server's own filesystem.

Install with `pip install "audrex-scanner[mcp]"` (Python 3.10+).
"""
from __future__ import annotations

import argparse
import os
import sys
import threading
from typing import Any, Dict, List, Optional

INSTRUCTIONS = (
    "Audrex checks infrastructure code against NIS2 Art. 21(2) and ISO/IEC 27001:2022 Annex A. "
    "Use scan_github_repo to scan a public GitHub repository (Terraform for AWS, GitHub Actions "
    "workflows, repository hygiene, committed credentials). Every finding names the NIS2 measure "
    "and ISO 27001 controls it affects and, where possible, includes a fix as a new file. Use "
    "list_nis2_measures and get_iso_control to explain requirements, and suggest_fix for a fix. "
    "Mappings are indicative engineering guidance, not legal advice. Secret values are always masked."
)

MAX_FINDINGS = 200
_scan_slots = threading.BoundedSemaphore(int(os.environ.get("AUDREX_MCP_CONCURRENT_SCANS", "2")))


def _result_payload(result, min_severity: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from .models import Severity

    shown = result.at_least(Severity.parse(min_severity))
    payload: Dict[str, Any] = {
        "files_scanned": result.files_scanned,
        "summary": result.counts(),
        "findings": [f.to_dict() for f in shown[:MAX_FINDINGS]],
        "truncated": len(shown) > MAX_FINDINGS,
        "parse_errors": result.parse_errors,
        "note": "Mappings are indicative, not legal advice. Fixes are suggestions to review as a pull request.",
    }
    if extra:
        payload.update(extra)
    return payload


def _server(remote: bool = False, host: str = "127.0.0.1", port: int = 8000):
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer as Server
    except ImportError:
        try:  # mcp 1.x
            from mcp.server.fastmcp import FastMCP as Server
        except ImportError:  # pragma: no cover - optional dependency
            print('The MCP server needs the optional extra: pip install "audrex-scanner[mcp]"', file=sys.stderr)
            raise SystemExit(2)

    from . import catalogue, fixes
    from .github_fetch import FetchError, fetch_public_repo
    from .rules import RULES, all_rules
    from .scanner import scan

    settings: Dict[str, Any] = {}
    if remote:
        # Stateful sessions with SSE responses: the SDK defaults, which Claude's connectors expect.
        settings.update(host=host, port=port)
        allowed = [h.strip() for h in os.environ.get("AUDREX_MCP_ALLOWED_HOSTS", "").split(",") if h.strip()]
        if allowed:
            try:
                from mcp.server.transport_security import TransportSecuritySettings

                settings["transport_security"] = TransportSecuritySettings(
                    enable_dns_rebinding_protection=True, allowed_hosts=allowed, allowed_origins=["https://claude.ai", "https://claude.com"],
                )
            except ImportError:  # older mcp versions without transport security settings
                pass
    provider = None
    if remote and os.environ.get("AUDREX_MCP_AUTH") == "github":
        from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions

        from .auth_github import SCOPE, GitHubAppAuthProvider

        provider = GitHubAppAuthProvider.from_env()
        settings["auth_server_provider"] = provider
        settings["auth"] = AuthSettings(
            issuer_url=provider.public_url,
            resource_server_url=f"{provider.public_url}/mcp",
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=[SCOPE],
        )
    try:
        mcp = Server("Audrex", instructions=INSTRUCTIONS, **settings)
    except TypeError:  # SDK without transport_security: keep host/port/stateless settings
        settings.pop("transport_security", None)
        mcp = Server("Audrex", instructions=INSTRUCTIONS, **settings)

    if not remote:
        @mcp.tool()
        def scan_directory(path: str, min_severity: str = "low", include_untracked: bool = False) -> Dict[str, Any]:
            """Scan a local directory (Terraform, GitHub workflows, committed secrets) and return findings
            mapped to NIS2 Art. 21(2) and ISO 27001:2022 Annex A. Secret values are masked."""
            result = scan(path, all_files=include_untracked)
            return _result_payload(result, min_severity, {"root": result.root})

    def _user_token() -> Optional[str]:
        if provider is None:
            return None
        from mcp.server.auth.middleware.auth_context import get_access_token

        at = get_access_token()
        return provider.github_token(at.subject if at else None)

    if provider is not None:
        from starlette.requests import Request
        from starlette.responses import HTMLResponse, RedirectResponse

        @mcp.custom_route("/github/callback", methods=["GET"])
        async def github_callback(request: Request):
            code, state = request.query_params.get("code"), request.query_params.get("state")
            if not code or not state:
                if request.query_params.get("setup_action") == "install":
                    return HTMLResponse("<p>Audrex GitHub App installed. You can close this tab and return to Claude.</p>")
                return HTMLResponse("<p>Missing sign-in parameters. Start again from your MCP client.</p>", status_code=400)
            from .auth_github import NotAllowed
            try:
                return RedirectResponse(await provider.handle_github_callback(code, state), status_code=302)
            except NotAllowed:
                return HTMLResponse("<p>This GitHub account is not allowed to use this Audrex connector. "
                                    "Ask the administrator to add it.</p>", status_code=403)
            except Exception:
                return HTMLResponse("<p>Sign-in failed or expired. Start again from your MCP client.</p>", status_code=400)

        @mcp.tool()
        def list_my_repositories() -> Dict[str, Any]:
            """List the GitHub repositories the Audrex app can read for the signed-in user.
            If a repository is missing, install the app on it (install_url)."""
            import json as _json
            import urllib.request as _ur

            token = _user_token()
            if not token:
                return {"error": "Not signed in to GitHub. Reconnect the Audrex connector."}
            def get(url):
                req = _ur.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "audrex-mcp"})
                with _ur.urlopen(req, timeout=20) as r:
                    return _json.loads(r.read().decode())
            repos = []
            for inst in get("https://api.github.com/user/installations?per_page=100").get("installations", []):
                data = get(f"https://api.github.com/user/installations/{inst['id']}/repositories?per_page=100")
                repos += [{"repository": x["full_name"], "private": x["private"]} for x in data.get("repositories", [])]
            return {"repositories": repos, "install_url": provider.install_url}

    @mcp.tool()
    def scan_github_repo(repository: str, ref: Optional[str] = None, min_severity: str = "low") -> Dict[str, Any]:
        """Scan a GitHub repository for NIS2 and ISO 27001 gaps. Public repositories always work;
        private ones work when you are signed in and the Audrex GitHub App is installed on them.

        repository: 'owner/name' or a github.com URL. ref: optional branch, tag or commit.
        min_severity: critical, high, medium, low or info. Returns findings with file and line,
        the NIS2 measure and ISO 27001 controls affected, and a suggested fix where available."""
        if not _scan_slots.acquire(timeout=30):
            return {"error": "The scanner is busy. Try again in a minute."}
        try:
            with fetch_public_repo(repository, ref, user_token=_user_token()) as (repo, root):
                result = scan(str(root), repo_checks=True, all_files=True)
                return _result_payload(result, min_severity, {"repository": repo, "ref": ref or "default branch"})
        except FetchError as exc:
            return {"error": str(exc)}
        except ValueError as exc:
            return {"error": str(exc)}
        finally:
            _scan_slots.release()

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


def _quiet_query_strings() -> None:
    """Keep OAuth codes and state out of the access log: log request paths without query strings."""
    import logging

    class _StripQuery(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            args = record.args
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str) and "?" in args[2]:
                record.args = args[:2] + (args[2].split("?", 1)[0] + "?…",) + args[3:]
            return True

    logging.getLogger("uvicorn.access").addFilter(_StripQuery())


def main(argv: Optional[List[str]] = None) -> None:
    p = argparse.ArgumentParser(prog="audrex-scanner-mcp", description="Audrex MCP server")
    p.add_argument("--http", action="store_true", help="serve over streamable HTTP (remote/hosted mode)")
    p.add_argument("--host", default=os.environ.get("AUDREX_MCP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("AUDREX_MCP_PORT", "8000")))
    args = p.parse_args(argv)
    if args.http:
        _quiet_query_strings()
        _server(remote=True, host=args.host, port=args.port).run(transport="streamable-http")
    else:
        _server().run()


if __name__ == "__main__":
    main()
