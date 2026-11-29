"""Core data types shared by checks, reports and the CLI."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, Optional, Tuple


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {names}") from None

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Rule:
    """A check the scanner can run, with its compliance mapping."""

    id: str
    title: str
    severity: Severity
    category: str  # "terraform" | "repository" | "secrets"
    description: str
    remediation: str
    nis2: Tuple[str, ...] = ()
    iso27001: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.label,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "nis2": list(self.nis2),
            "iso27001": list(self.iso27001),
        }


@dataclass
class Fix:
    """A suggested change. Fixes are always new files; existing files are never overwritten."""

    path: str  # path relative to the scanned root
    content: str
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "content": self.content, "description": self.description}


@dataclass
class Finding:
    rule: Rule
    path: str  # path relative to the scanned root
    message: str
    line: Optional[int] = None
    resource: Optional[str] = None
    severity: Optional[Severity] = None  # overrides rule.severity when set
    fix: Optional[Fix] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def effective_severity(self) -> Severity:
        return self.severity if self.severity is not None else self.rule.severity

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule.id,
            "title": self.rule.title,
            "severity": self.effective_severity.label,
            "path": self.path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "nis2": list(self.rule.nis2),
            "iso27001": list(self.rule.iso27001),
            "remediation": self.rule.remediation,
            "fix": self.fix.to_dict() if self.fix else None,
        }
