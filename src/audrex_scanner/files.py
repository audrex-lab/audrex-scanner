"""Find the files to scan.

Inside a git repository only tracked files are scanned, because that is what gets committed and
shared. Outside git the directory is walked, skipping dependency and build folders.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import List, Tuple

SKIP_DIRS = {
    ".git", "node_modules", ".terraform", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", "out", "vendor", "target", ".tox", ".mypy_cache", ".pytest_cache",
}
MAX_FILE_BYTES = 1_000_000


def list_files(root: Path) -> Tuple[List[str], bool]:
    """Return (paths relative to root with forward slashes, whether they came from git)."""
    tracked = _git_ls_files(root)
    if tracked is not None:
        return sorted(p for p in tracked if (root / p).is_file()), True
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            full = Path(dirpath) / name
            found.append(full.relative_to(root).as_posix())
    return sorted(found), False


def _git_ls_files(root: Path):
    try:
        subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, check=True,
        )
        # Run from root, so paths come back relative to root even inside a larger repo.
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--cached", "--", "."],
            capture_output=True, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def read_text(path: Path):
    """Read a text file, or return None for binary or oversized files."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", "replace")
