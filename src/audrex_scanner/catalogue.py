"""Access to the bundled NIS2 and ISO 27001 catalogue."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

import yaml

_DIR = Path(__file__).parent / "catalogue"


@lru_cache(maxsize=None)
def _load(name: str) -> Dict[str, Any]:
    with (_DIR / name).open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def nis2_measures() -> List[Dict[str, Any]]:
    return list(_load("nis2_art21.yaml")["measures"])


def iso_controls() -> List[Dict[str, Any]]:
    return list(_load("iso27001_2022_annex_a.yaml")["controls"])


def nis2_to_iso() -> List[Dict[str, Any]]:
    return list(_load("nis2_to_iso27001.yaml")["mappings"])


def nis2_by_id() -> Dict[str, Dict[str, Any]]:
    return {m["id"]: m for m in nis2_measures()}


def iso_by_id() -> Dict[str, Dict[str, Any]]:
    return {c["id"]: c for c in iso_controls()}


def nis2_ref(measure_id: str) -> str:
    m = nis2_by_id().get(measure_id)
    return m["ref"] if m else measure_id


def describe_nis2(measure_id: str) -> Dict[str, Any]:
    """A NIS2 measure together with the ISO controls it maps to."""
    measure = dict(nis2_by_id()[measure_id])
    iso = iso_by_id()
    mapping = next((m for m in nis2_to_iso() if m["nis2"] == measure_id), {"controls": [], "clauses": []})
    measure["iso27001_controls"] = [iso[c] for c in mapping["controls"]]
    measure["iso27001_clauses"] = list(mapping.get("clauses", []))
    return measure


def describe_iso(control_id: str) -> Dict[str, Any]:
    """An ISO control together with the NIS2 measures that map to it."""
    control = dict(iso_by_id()[control_id])
    control["nis2_measures"] = [
        nis2_by_id()[m["nis2"]] for m in nis2_to_iso() if control_id in m["controls"]
    ]
    return control
