"""Upload stage: stream release ZIPs and SHA256SUMS to Pixeldrain when configured."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import requests

from porter.context import PortContext
from porter.github import sha256_file
from porter.tools import upload_pixeldrain


def _collect_upload_files(ctx: PortContext) -> list[Path]:
    """Collect ``out/*.zip`` and ``out/SHA256SUMS`` for upload."""
    files: list[Path] = []
    if ctx.out_dir.is_dir():
        files.extend(sorted(p for p in ctx.out_dir.glob("*.zip") if p.is_file()))
        sums_file = ctx.out_dir / "SHA256SUMS"
        if sums_file.is_file():
            files.append(sums_file)
    return files


@dataclass(frozen=True)
class UploadStage:
    """Upload release artifacts in ``out/`` to Pixeldrain."""

    name: str = "upload"
    description: str = "Upload release ZIPs and SHA256SUMS to Pixeldrain"

    def run(self, ctx: PortContext) -> None:
        api_key = ctx.config.pixeldrain_api_key.strip()
        if not api_key:
            ctx.log("pixeldrain_api_key is empty; skipping upload stage.", level="INFO")
            ctx.extra["uploaded_urls"] = {}
            return

        files = _collect_upload_files(ctx)
        if not files:
            ctx.log(f"No release artifacts found in {ctx.out_dir}; skipping upload.", level="WARN")
            ctx.extra["uploaded_urls"] = {}
            return

        uploaded: dict[str, str] = {}
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()

        with requests.Session() as session:
            for path in files:
                size = path.stat().st_size
                ctx.log(f"Uploading {path.name} ({size} bytes) to Pixeldrain...", level="INFO")
                url = upload_pixeldrain.upload_file(path, api_key, session)
                uploaded[path.name] = url
                ctx.log(f"Uploaded {path.name}: {url}", level="INFO")

                if summary_path:
                    digest = sha256_file(path)
                    safe_name = (
                        path.name.replace("\\", "\\\\")
                        .replace("[", "\\[")
                        .replace("]", "\\]")
                    )
                    with open(summary_path, "a", encoding="utf-8") as fh:
                        fh.write(f"- [{safe_name}]({url}) — SHA-256: `{digest}`\n")

        ctx.extra["uploaded_urls"] = uploaded


STAGE = UploadStage()
