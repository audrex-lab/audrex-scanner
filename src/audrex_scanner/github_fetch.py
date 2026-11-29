"""Download a public GitHub repository snapshot safely, for remote (hosted) scans.

The remote MCP server never runs `git` against user input. It downloads the tarball GitHub
serves for a public repository, with hard limits on download size, unpacked size, file count
and time, and unpacks it with path-traversal protection into a temporary directory.
"""
from __future__ import annotations

import io
import os
import re
import tarfile
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Tuple

MAX_DOWNLOAD_BYTES = 40 * 1024 * 1024
MAX_UNPACKED_BYTES = 200 * 1024 * 1024
MAX_FILES = 20_000
MAX_FILE_BYTES = 1_000_000
TIMEOUT_SECONDS = 45

_REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


class FetchError(Exception):
    """A user-facing reason the repository could not be fetched."""


def parse_repo(spec: str) -> str:
    """Accept 'owner/name' or a github.com URL and return 'owner/name'."""
    s = spec.strip()
    s = re.sub(r"^(https?://)?(www\.)?github\.com/", "", s, flags=re.I)
    s = re.sub(r"\.git$", "", s).strip("/")
    parts = s.split("/")
    if len(parts) >= 2:
        s = f"{parts[0]}/{parts[1]}"
    if not _REPO.match(s) or ".." in s:
        raise FetchError("Use a public GitHub repository as owner/name, for example hashicorp/terraform-provider-aws.")
    return s


NOT_FOUND_PUBLIC = "Repository not found, or it is private. Sign in with the private connector (mcp-private.audrex.ai) to scan private repositories."
NOT_FOUND_PRIVATE = "Repository not found, or the Audrex GitHub App is not installed on it. Install it on this repository and try again."


def _not_found_message(token: Optional[str]) -> str:
    return NOT_FOUND_PRIVATE if token and token != os.environ.get("GITHUB_TOKEN") else NOT_FOUND_PUBLIC


def _download(url: str, token: Optional[str]) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "audrex-scanner"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            chunks, total = [], 0
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise FetchError("Repository is too large for a hosted scan (over 40 MB). Run audrex-scanner locally instead.")
                chunks.append(chunk)
            return b"".join(chunks)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise FetchError(_not_found_message(token)) from None
        raise FetchError(f"GitHub returned HTTP {exc.code}. Try again in a minute.") from None
    except urllib.error.URLError:
        raise FetchError("Could not reach GitHub. Try again in a minute.") from None


def _safe_extract(data: bytes, dest: Path) -> Path:
    files, unpacked = 0, 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        members = []
        for m in tar.getmembers():
            name = m.name
            if name.startswith(("/", "\\")) or ".." in Path(name).parts:
                continue
            if not (m.isfile() or m.isdir()):
                continue  # no symlinks, devices or hard links
            m.mode = 0o755 if m.isdir() else 0o644  # normalise permissions
            if m.isfile():
                if m.size > MAX_FILE_BYTES:
                    continue
                files += 1
                unpacked += m.size
                if files > MAX_FILES or unpacked > MAX_UNPACKED_BYTES:
                    raise FetchError("Repository is too large for a hosted scan. Run audrex-scanner locally instead.")
            members.append(m)
        if hasattr(tarfile, "data_filter"):
            tar.extractall(dest, members=members, filter="data")
        else:  # pragma: no cover - Python < 3.12; members were already vetted above
            tar.extractall(dest, members=members)
    roots = [p for p in dest.iterdir() if p.is_dir()]
    if len(roots) != 1:
        raise FetchError("Unexpected archive layout from GitHub.")
    return roots[0]


@contextmanager
def fetch_public_repo(spec: str, ref: Optional[str] = None, user_token: Optional[str] = None) -> Iterator[Tuple[str, Path]]:
    """Yield (owner/name, directory) for a temporary snapshot; removed afterwards.

    With user_token (a signed-in user's read-only GitHub App token) private repositories the
    user installed the app on can be fetched too, through the GitHub API tarball endpoint.
    """
    repo = parse_repo(spec)
    ref = (ref or "HEAD").strip()
    if not _REF.match(ref) or ".." in ref:
        raise FetchError("Invalid branch, tag or commit.")
    if user_token:
        url = f"https://api.github.com/repos/{repo}/tarball" + ("" if ref == "HEAD" else f"/{ref}")
        data = _download(url, user_token)
    else:
        url = f"https://codeload.github.com/{repo}/tar.gz/{ref}"
        data = _download(url, os.environ.get("GITHUB_TOKEN") or None)
    with tempfile.TemporaryDirectory(prefix="audrex-scan-") as tmp:
        root = _safe_extract(data, Path(tmp))
        yield repo, root
