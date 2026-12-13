"""GitHub Release API client, asset matcher, and verified cached downloader."""

from __future__ import annotations

import hashlib
import os
import re
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import requests

GITHUB_API_BASE = "https://api.github.com"
_USER_AGENT = "gt2pro-coloros-porter/2.0"


def _github_headers(token: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": _USER_AGENT,
    }
    tok = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def sha256_file(path: Path) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(path: Path, expected_sha256: str) -> None:
    """Verify ``path`` matches ``expected_sha256`` (case-insensitive)."""
    expected = expected_sha256.strip().lower()
    if not expected:
        return
    actual = sha256_file(path)
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {path.name}: expected {expected}, got {actual}"
        )


def verify_zip(path: Path) -> None:
    """Verify ``path`` is a valid ZIP archive with intact CRC checksums."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise ValueError(f"Corrupt ZIP entry {bad!r} in {path.name}")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid ZIP archive: {path}") from exc


def fetch_release(
    repo: str,
    tag: str = "latest",
    *,
    token: str | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    """Fetch release metadata from GitHub for ``latest`` or ``tags/<tag>``."""
    repo_clean = repo.strip().strip("/")
    tag_clean = tag.strip()
    if not tag_clean or tag_clean == "latest":
        url = f"{GITHUB_API_BASE}/repos/{repo_clean}/releases/latest"
    else:
        url = f"{GITHUB_API_BASE}/repos/{repo_clean}/releases/tags/{tag_clean}"

    resp = requests.get(url, headers=_github_headers(token), timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError(f"Unexpected GitHub API response for {url}")
    return data


def find_release_asset(
    release: Mapping[str, Any],
    pattern: str | re.Pattern[str],
) -> dict[str, Any]:
    """Return the first release asset whose ``name`` matches ``pattern``."""
    regex = re.compile(pattern) if isinstance(pattern, str) else pattern
    assets = release.get("assets") or []
    for asset in assets:
        name = str(asset.get("name", ""))
        if regex.search(name):
            return dict(asset)
    tag_name = release.get("tag_name", "<unknown>")
    available = [str(a.get("name", "")) for a in assets]
    raise LookupError(
        f"No release asset matching {regex.pattern!r} in tag {tag_name!r}; "
        f"available: {available}"
    )


def download_file(
    url: str,
    dest: Path,
    *,
    expected_sha256: str = "",
    verify_zip_archive: bool = False,
    headers: Mapping[str, str] | None = None,
    force: bool = False,
    timeout: int = 120,
) -> Path:
    """Download ``url`` to ``dest`` atomically, reusing valid cached files."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)

    if not force and dest.is_file() and dest.stat().st_size > 0:
        try:
            if expected_sha256:
                verify_sha256(dest, expected_sha256)
            if verify_zip_archive:
                verify_zip(dest)
            return dest
        except ValueError:
            dest.unlink(missing_ok=True)

    req_headers = {"User-Agent": _USER_AGENT}
    if headers:
        req_headers.update(headers)

    tmp_path = dest.with_name(f"{dest.name}.part")
    try:
        with requests.get(url, headers=req_headers, stream=True, timeout=timeout) as resp:
            resp.raise_for_status()
            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=1024 * 256):
                    if chunk:
                        fh.write(chunk)

        if expected_sha256:
            verify_sha256(tmp_path, expected_sha256)
        if verify_zip_archive:
            verify_zip(tmp_path)

        tmp_path.replace(dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return dest


def download_release_asset(
    repo: str,
    asset_pattern: str | re.Pattern[str],
    dest_dir: Path,
    *,
    tag: str = "latest",
    dest_name: str | None = None,
    expected_sha256: str = "",
    verify_zip_archive: bool = False,
    token: str | None = None,
    force: bool = False,
) -> Path:
    """Resolve a GitHub release asset by regex and download it into ``dest_dir``."""
    release = fetch_release(repo, tag=tag, token=token)
    asset = find_release_asset(release, asset_pattern)
    download_url = str(asset["browser_download_url"])
    filename = dest_name or str(asset["name"])

    # Use GitHub's native digest field ("sha256:...") when caller did not pin one
    effective_sha = expected_sha256.strip()
    if not effective_sha:
        digest = str(asset.get("digest") or "")
        if digest.lower().startswith("sha256:"):
            effective_sha = digest.split(":", 1)[1].strip()

    return download_file(
        download_url,
        Path(dest_dir) / filename,
        expected_sha256=effective_sha,
        verify_zip_archive=verify_zip_archive,
        headers=_github_headers(token),
        force=force,
    )
