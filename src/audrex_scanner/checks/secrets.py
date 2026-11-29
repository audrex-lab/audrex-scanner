"""Committed-credential checks. Only well-known, high-confidence formats are matched, to keep
false positives low. Add `audrex:ignore` to a line to suppress a finding on it."""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import List, Tuple

from ..files import read_text
from ..models import Finding
from ..rules import get_rule

PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS access key ID", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Slack webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{40,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[a-z0-9]{2,8}-[A-Za-z0-9_-]{80,}\b")),
]

# Documented example values that are safe to ignore.
ALLOWLIST = {"AKIAIOSFODNN7EXAMPLE"}
PLACEHOLDER = re.compile(r"x{6,}|X{6,}|\.\.\.|EXAMPLE|example|your[_-]|placeholder|redacted|0{10,}|(.)\1{11,}", re.I)
BASE64_LINE = re.compile(r"^\s*(?:[A-Za-z0-9+/=]{40,}|Proc-Type:|Comment:|b3BlbnNzaC1rZXktdjE)")
ENV_SAFE_SUFFIXES = {".example", ".sample", ".template", ".dist", ".defaults"}


def mask(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "…"
    return f"{value[:6]}…{value[-2:]}"


def _is_real(label: str, value: str, rest_of_line: str, next_line: str) -> bool:
    """Filter out documentation placeholders such as xoxb-xxxxxxxx or a key header followed by '...'."""
    if value in ALLOWLIST:
        return False
    if label == "Private key":
        # A real PEM block has base64 (or PEM headers) on the next line, not "..." or prose.
        return not rest_of_line.strip() and BASE64_LINE.match(next_line) is not None
    body = value.split("_", 1)[-1] if label.startswith("GitHub") else value
    return PLACEHOLDER.search(body) is None


def run(root: Path, files: List[str], tracked: bool) -> List[Finding]:
    out: List[Finding] = []
    for rel in files:
        name = PurePosixPath(rel).name
        if tracked and (name == ".env" or (name.startswith(".env.") and PurePosixPath(name).suffix not in ENV_SAFE_SUFFIXES)):
            out.append(Finding(get_rule("AUDX-SEC-002"), rel, f"{rel} is tracked in git."))
        text = read_text(root / rel)
        if not text:
            continue
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            if "audrex:ignore" in line:
                continue
            for label, pattern in PATTERNS:
                for m in pattern.finditer(line):
                    if not _is_real(label, m.group(0), line[m.end():], lines[lineno] if lineno < len(lines) else ""):
                        continue
                    out.append(Finding(
                        get_rule("AUDX-SEC-001"), rel, f"{label} found: {mask(m.group(0))}",
                        line=lineno, extra={"kind": label},
                    ))
    return out
