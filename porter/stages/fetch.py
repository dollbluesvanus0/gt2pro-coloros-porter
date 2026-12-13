"""Fetch stage: resolve and concurrently download base/port/second ROM ZIPs."""

from __future__ import annotations

import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import download_file, verify_zip
from porter.tools import fetch_rom_url as rom_resolver

_MAX_DOWNLOAD_WORKERS = 2


def _resolve_local_path(spec: str, work_dir: Path) -> Path | None:
    """Return an existing local file path if ``spec`` points to one, else ``None``."""
    raw = spec.strip()
    if not raw or rom_resolver.is_direct_url(raw):
        return None
    candidate = Path(raw).expanduser()
    if candidate.is_file():
        return candidate.resolve()
    rel_candidate = (work_dir / raw).resolve()
    if rel_candidate.is_file():
        return rel_candidate
    return None


def _resolve_rom_source(spec: str, ctx: PortContext) -> tuple[str, Path | str]:
    """Classify a ROM spec as ``("local", Path)`` or ``("remote", url)``."""
    cleaned = spec.strip()
    local = _resolve_local_path(cleaned, ctx.work_dir)
    if local is not None:
        return ("local", local)
    if rom_resolver.is_direct_url(cleaned):
        return ("remote", cleaned)
    ctx.log(f"Resolving ROM query via fetch_rom_url: {cleaned}", level="INFO")
    resolved_url = rom_resolver.fetch_rom_url(cleaned)
    return ("remote", resolved_url)


def _find_downloader(ctx: PortContext, name: str) -> Path | None:
    try:
        return ctx.resolve_tool(name)
    except FileNotFoundError:
        found = shutil.which(name)
        return Path(found) if found else None


def _download_rom_zip(url: str, dest: Path, ctx: PortContext) -> Path:
    """Download ``url`` into ``dest`` using aria2c, curl, or ``porter.github.download_file``."""
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Reuse valid cached download
    if dest.is_file() and dest.stat().st_size > 0:
        try:
            verify_zip(dest)
            ctx.log(f"Reusing cached ROM archive: {dest}", level="INFO")
            return dest
        except ValueError:
            ctx.log(f"Cached archive {dest.name} is corrupt; re-downloading.", level="WARN")
            dest.unlink(missing_ok=True)

    tmp_path = dest.with_name(f"{dest.name}.part")
    aria2c = _find_downloader(ctx, "aria2c")
    curl = _find_downloader(ctx, "curl")

    try:
        if aria2c is not None:
            ctx.log(f"Downloading {dest.name} via aria2c...", level="INFO")
            ctx.run_cmd(
                [
                    aria2c,
                    "--max-connection-per-server=8",
                    "--split=8",
                    "--min-split-size=10M",
                    "--continue=true",
                    "--allow-overwrite=true",
                    "--auto-file-renaming=false",
                    "-d",
                    str(dest.parent),
                    "-o",
                    tmp_path.name,
                    url,
                ],
                check=True,
            )
            verify_zip(tmp_path)
            tmp_path.replace(dest)
            return dest

        if curl is not None:
            ctx.log(f"Downloading {dest.name} via curl...", level="INFO")
            ctx.run_cmd(
                [
                    curl,
                    "-fSL",
                    "--retry",
                    "3",
                    "--continue-at",
                    "-",
                    "-o",
                    str(tmp_path),
                    url,
                ],
                check=True,
            )
            verify_zip(tmp_path)
            tmp_path.replace(dest)
            return dest

        ctx.log(f"Downloading {dest.name} via Python HTTP client...", level="INFO")
        return download_file(url, dest, verify_zip_archive=True)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class FetchStage:
    """Resolve and download base, port, and optional second port ROM ZIPs."""

    name: str = "fetch"
    description: str = "Resolve and download base/port ROM archives"

    def run(self, ctx: PortContext) -> None:
        base_spec = ctx.config.base_rom_url.strip()
        port_spec = ctx.config.port_rom_url.strip()
        second_spec = ctx.config.second_port_rom_url.strip()

        if not base_spec:
            raise ValueError("base_rom_url must be configured before running the fetch stage")
        if not port_spec:
            raise ValueError("port_rom_url must be configured before running the fetch stage")

        inputs_dir = ctx.build_dir / "inputs"
        inputs_dir.mkdir(parents=True, exist_ok=True)

        slots: list[tuple[str, str]] = [("base", base_spec), ("port", port_spec)]
        if second_spec:
            slots.append(("second", second_spec))

        resolved_paths: dict[str, Path] = {}
        remote_jobs: list[tuple[str, str, Path]] = []

        for slot, spec in slots:
            kind, target = _resolve_rom_source(spec, ctx)
            if kind == "local":
                assert isinstance(target, Path)
                ctx.log(f"Using local {slot} ROM: {target}", level="INFO")
                verify_zip(target)
                resolved_paths[slot] = target
            else:
                assert isinstance(target, str)
                remote_jobs.append((slot, target, inputs_dir / f"{slot}.zip"))

        if remote_jobs:
            workers = min(_MAX_DOWNLOAD_WORKERS, len(remote_jobs))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {
                    pool.submit(_download_rom_zip, url, dest, ctx): slot
                    for slot, url, dest in remote_jobs
                }
                for fut in as_completed(future_map):
                    slot = future_map[fut]
                    resolved_paths[slot] = fut.result()

        ctx.extra["base_zip"] = resolved_paths["base"]
        ctx.extra["port_zip"] = resolved_paths["port"]
        if "second" in resolved_paths:
            ctx.extra["second_zip"] = resolved_paths["second"]
        else:
            ctx.extra["second_zip"] = None


STAGE = FetchStage()
