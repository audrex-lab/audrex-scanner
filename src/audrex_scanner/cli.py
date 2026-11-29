"""Command-line interface: `audrex-scanner scan|rules|controls|explain`."""
from __future__ import annotations

import argparse
import json
import re
import sys
from typing import List, Optional

from . import __version__, catalogue
from .models import Severity
from .report import RENDERERS
from .rules import RULES, all_rules
from .scanner import scan, write_fixes

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _severity_or_none(value: str) -> Optional[Severity]:
    return None if value.lower() == "none" else Severity.parse(value)


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        fail_on = _severity_or_none(args.fail_on)
        min_sev = Severity.parse(args.min_severity)
        result = scan(
            args.path,
            repo_checks=False if args.no_repo_checks else None,
            secret_checks=not args.no_secrets,
            all_files=args.all_files,
            exclude=args.exclude,
            ignore_rules=args.ignore_rule,
        )
    except (ValueError, NotADirectoryError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    shown = result.at_least(min_sev)
    renderer = RENDERERS[args.format]
    if args.format == "text":
        color = sys.stdout.isatty() and not args.output and not args.no_color
        output = renderer(result, shown, color=color)
    else:
        output = renderer(result, shown)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"wrote {args.format} report to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(output)

    if args.write_fixes or args.apply_fixes:
        try:
            written = write_fixes(result, None if args.apply_fixes else args.write_fixes)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        for path, status in written:
            print(f"fix {status}: {path}", file=sys.stderr)

    if fail_on is not None and result.at_least(fail_on):
        return EXIT_FINDINGS
    return EXIT_OK


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.json:
        print(json.dumps([r.to_dict() for r in rules], indent=2))
        return EXIT_OK
    for r in rules:
        nis2 = ", ".join(catalogue.nis2_ref(m) for m in r.nis2)
        print(f"{r.id:14} {r.severity.label:8} {r.title}")
        print(f"{'':14} NIS2 {nis2} · ISO 27001 {', '.join(r.iso27001)}")
    return EXIT_OK


def _cmd_controls(args: argparse.Namespace) -> int:
    if args.framework == "nis2":
        items = [catalogue.describe_nis2(m["id"]) for m in catalogue.nis2_measures()]
        if args.json:
            print(json.dumps(items, indent=2))
            return EXIT_OK
        for m in items:
            print(f"{m['ref']:15} {m['title']}")
            print(f"{'':15} ISO 27001: {', '.join(c['id'] for c in m['iso27001_controls'])}")
    else:
        items = [catalogue.describe_iso(c["id"]) for c in catalogue.iso_controls()]
        if args.json:
            print(json.dumps(items, indent=2))
            return EXIT_OK
        for c in items:
            nis2 = ", ".join(m["ref"] for m in c["nis2_measures"]) or "-"
            print(f"{c['id']:8} {c['title']}  [NIS2: {nis2}]")
    return EXIT_OK


def _normalise_nis2(term: str) -> Optional[str]:
    m = re.fullmatch(r"(?:art\.?\s*)?21\s*[.(]\s*2\s*[.)]\s*[.(]?\s*([a-j])\s*\)?", term.strip(), re.I)
    return f"21.2.{m.group(1).lower()}" if m else None


def _cmd_explain(args: argparse.Namespace) -> int:
    term = args.id.strip()
    if term.upper() in RULES:
        r = RULES[term.upper()]
        print(f"{r.id}  {r.title}  [{r.severity.label}]\n")
        print(r.description + "\n")
        print("Fix: " + r.remediation + "\n")
        for m in r.nis2:
            measure = catalogue.nis2_by_id()[m]
            print(f"NIS2 {measure['ref']}: {measure['title']}")
        for c in r.iso27001:
            print(f"ISO 27001 {c}: {catalogue.iso_by_id()[c]['title']}")
        return EXIT_OK
    iso_id = term.upper() if term.upper().startswith("A.") else f"A.{term}"
    if iso_id in catalogue.iso_by_id():
        c = catalogue.describe_iso(iso_id)
        print(f"ISO 27001:2022 {c['id']}: {c['title']}")
        for m in c["nis2_measures"]:
            print(f"  NIS2 {m['ref']}: {m['title']}")
        rules = [r.id for r in all_rules() if iso_id in r.iso27001]
        print(f"  Checked by: {', '.join(rules) if rules else 'no automated rule yet'}")
        return EXIT_OK
    nis2_id = _normalise_nis2(term) or (term if term in catalogue.nis2_by_id() else None)
    if nis2_id and nis2_id in catalogue.nis2_by_id():
        m = catalogue.describe_nis2(nis2_id)
        print(f"NIS2 {m['ref']}: {m['title']}\n{m['summary']}\n")
        for c in m["iso27001_controls"]:
            print(f"  ISO 27001 {c['id']}: {c['title']}")
        rules = [r.id for r in all_rules() if nis2_id in r.nis2]
        print(f"  Checked by: {', '.join(rules) if rules else 'no automated rule yet'}")
        return EXIT_OK
    print(f"error: no rule, ISO control or NIS2 measure called {term!r}", file=sys.stderr)
    return EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="audrex-scanner",
        description="Check Terraform and GitHub repositories against NIS2 Art. 21 and ISO 27001:2022 Annex A.",
    )
    p.add_argument("--version", action="version", version=f"audrex-scanner {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a directory")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--format", "-f", choices=sorted(RENDERERS), default="text")
    s.add_argument("--output", "-o", help="write the report to a file")
    s.add_argument("--fail-on", default="high",
                   help="exit 1 if a finding at or above this severity exists (critical|high|medium|low|info|none)")
    s.add_argument("--min-severity", default="info", help="only report findings at or above this severity")
    s.add_argument("--write-fixes", metavar="DIR", help="write suggested fix files into DIR for review")
    s.add_argument("--apply-fixes", action="store_true",
                   help="create suggested fix files inside the scanned directory (never overwrites)")
    s.add_argument("--no-repo-checks", action="store_true", help="skip repository and GitHub Actions checks")
    s.add_argument("--no-secrets", action="store_true", help="skip committed-credential checks")
    s.add_argument("--all-files", action="store_true", help="also scan files that are not tracked by git")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths")
    s.add_argument("--ignore-rule", action="append", default=[], metavar="ID", help="skip a rule, e.g. AUDX-TF-009")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=_cmd_scan)

    r = sub.add_parser("rules", help="list the rules and their NIS2 / ISO 27001 mapping")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=_cmd_rules)

    c = sub.add_parser("controls", help="list NIS2 measures or ISO 27001 controls with their mapping")
    c.add_argument("framework", choices=["nis2", "iso27001"])
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=_cmd_controls)

    e = sub.add_parser("explain", help="explain a rule (AUDX-TF-001), ISO control (A.8.24) or NIS2 measure (21(2)(h))")
    e.add_argument("id")
    e.set_defaults(func=_cmd_explain)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "write_fixes", None) and getattr(args, "apply_fixes", False):
        print("error: use either --write-fixes or --apply-fixes", file=sys.stderr)
        return EXIT_ERROR
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
