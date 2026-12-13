"""On-demand downloader and cacher for heavy external tools into ``assets/tools/``.

Keeps the git repository lightweight by fetching Java JARs (``apktool.jar``,
``APKEditor.jar``, ``smali.jar``, ``baksmali.jar``) and ``ksud`` on first use
with SHA-256 / archive verification.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from porter.github import download_file, download_release_asset

# Pinned official Apktool 3.0.3 release + verified SHA-256 digest
APKTOOL_REPO = "iBotPeaches/Apktool"
APKTOOL_TAG = "v3.0.3"
APKTOOL_ASSET_PATTERN = r"^apktool_3\.0\.3\.jar$"
APKTOOL_SHA256 = "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423"

# REAndroid/APKEditor latest release
APKEDITOR_REPO = "REAndroid/APKEditor"
APKEDITOR_ASSET_PATTERN = r"^APKEditor.*\.jar$"

# google/smali (fat jars on Maven Central / GitHub Releases)
SMALI_VERSION = "3.0.5"
SMALI_REPO = "google/smali"
SMALI_FALLBACK_URL = (
    f"https://repo1.maven.org/maven2/com/android/tools/smali/smali/"
    f"{SMALI_VERSION}/smali-{SMALI_VERSION}-fat.jar"
)
BAKSMALI_FALLBACK_URL = (
    f"https://repo1.maven.org/maven2/com/android/tools/smali/baksmali/"
    f"{SMALI_VERSION}/baksmali-{SMALI_VERSION}-fat.jar"
)

# KernelSU userspace binary (Linux x86_64)
KSUD_REPO = "tiann/KernelSU"
KSUD_ASSET_PATTERN = r"ksud.*x86_64.*linux|ksud-x86_64-unknown-linux-musl"


def _tools_dir(assets_dir: Path) -> Path:
    d = Path(assets_dir) / "tools"
    d.mkdir(parents=True, exist_ok=True)
    return d


def ensure_apktool(assets_dir: Path, *, force: bool = False) -> Path:
    """Download and cache SHA-256 verified ``apktool.jar`` in ``assets/tools/``."""
    tools = _tools_dir(assets_dir)
    dest = tools / "apktool.jar"
    if not force and dest.is_file():
        return download_file(
            f"https://github.com/{APKTOOL_REPO}/releases/download/{APKTOOL_TAG}/apktool_3.0.3.jar",
            dest,
            expected_sha256=APKTOOL_SHA256,
            verify_zip_archive=True,
            force=False,
        )
    return download_release_asset(
        APKTOOL_REPO,
        APKTOOL_ASSET_PATTERN,
        tools,
        tag=APKTOOL_TAG,
        dest_name="apktool.jar",
        expected_sha256=APKTOOL_SHA256,
        verify_zip_archive=True,
        force=force,
    )


def ensure_apkeditor(assets_dir: Path, *, force: bool = False) -> Path:
    """Download and cache ``APKEditor.jar`` in ``assets/tools/``."""
    tools = _tools_dir(assets_dir)
    dest = tools / "APKEditor.jar"
    if not force and dest.is_file() and dest.stat().st_size > 0:
        return dest
    return download_release_asset(
        APKEDITOR_REPO,
        APKEDITOR_ASSET_PATTERN,
        tools,
        tag="latest",
        dest_name="APKEditor.jar",
        verify_zip_archive=True,
        force=force,
    )


def ensure_smali(assets_dir: Path, *, force: bool = False) -> tuple[Path, Path]:
    """Download and cache ``smali.jar`` and ``baksmali.jar`` in ``assets/tools/``."""
    tools = _tools_dir(assets_dir)
    smali_dest = tools / "smali.jar"
    baksmali_dest = tools / "baksmali.jar"

    if not force and smali_dest.is_file() and baksmali_dest.is_file():
        return smali_dest, baksmali_dest

    try:
        smali_path = download_release_asset(
            SMALI_REPO,
            r"^smali-.*\.jar$",
            tools,
            tag=f"v{SMALI_VERSION}",
            dest_name="smali.jar",
            verify_zip_archive=True,
            force=force,
        )
        baksmali_path = download_release_asset(
            SMALI_REPO,
            r"^baksmali-.*\.jar$",
            tools,
            tag=f"v{SMALI_VERSION}",
            dest_name="baksmali.jar",
            verify_zip_archive=True,
            force=force,
        )
        return smali_path, baksmali_path
    except Exception:
        smali_path = download_file(
            SMALI_FALLBACK_URL,
            smali_dest,
            verify_zip_archive=True,
            force=force,
        )
        baksmali_path = download_file(
            BAKSMALI_FALLBACK_URL,
            baksmali_dest,
            verify_zip_archive=True,
            force=force,
        )
        return smali_path, baksmali_path


def ensure_ksud(assets_dir: Path, *, force: bool = False) -> Path:
    """Download and cache executable Linux x86_64 ``ksud`` in ``assets/tools/``."""
    tools = _tools_dir(assets_dir)
    dest = tools / "ksud"
    if not force and dest.is_file() and dest.stat().st_size > 0:
        return dest
    path = download_release_asset(
        KSUD_REPO,
        KSUD_ASSET_PATTERN,
        tools,
        tag="latest",
        dest_name="ksud",
        force=force,
    )
    current_mode = os.stat(path).st_mode
    os.chmod(path, current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def ensure_tool(name: str, assets_dir: Path, *, force: bool = False) -> Path:
    """Dispatch on-demand fetch by short tool name."""
    norm = name.strip().lower()
    if norm in {"apktool", "apktool.jar"}:
        return ensure_apktool(assets_dir, force=force)
    if norm in {"apkeditor", "apkeditor.jar"}:
        return ensure_apkeditor(assets_dir, force=force)
    if norm in {"smali", "smali.jar"}:
        return ensure_smali(assets_dir, force=force)[0]
    if norm in {"baksmali", "baksmali.jar"}:
        return ensure_smali(assets_dir, force=force)[1]
    if norm == "ksud":
        return ensure_ksud(assets_dir, force=force)
    raise ValueError(f"Unknown on-demand tool: {name!r}")
