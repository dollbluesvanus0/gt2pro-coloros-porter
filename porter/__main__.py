"""CLI entry point for Realme GT 2 Pro ColorOS/OOS 16-17 ROM Porter."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from porter import __version__
from porter.config import PortConfig
from porter.context import PortContext
from porter.stages import discover_stages, run_stages
from porter.tools_fetch import ensure_apkeditor, ensure_apktool, ensure_ksud, ensure_smali


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port.py",
        description=(
            "Realme GT 2 Pro (RMX3300/RMX3301/RE547F/RED8ACL1) "
            "ColorOS / OxygenOS 16-17 ROM Porter"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to port.toml configuration file (default: <work-dir>/port.toml)",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Workspace root directory (default: repository root)",
    )

    # ROM source overrides
    rom_group = parser.add_argument_group("ROM sources")
    rom_group.add_argument("--base", dest="base_rom_url", default=None, help="Base ROM URL or local path")
    rom_group.add_argument("--port", dest="port_rom_url", default=None, help="Port donor ROM URL or local path")
    rom_group.add_argument(
        "--second-port",
        dest="second_port_rom_url",
        default=None,
        help="Optional second donor ROM URL or local path",
    )

    # Packing overrides
    pack_group = parser.add_argument_group("Packing & OTA")
    pack_group.add_argument(
        "--pack-method",
        choices=("ota", "fastboot", "dsu"),
        default=None,
        help="Output package format (ota, fastboot, or dsu)",
    )
    pack_group.add_argument(
        "--ota-engine",
        choices=("auto", "rust", "delta", "stock"),
        default=None,
        help="OTA payload generation engine",
    )
    pack_group.add_argument("--erofs-compression", default=None, help="EROFS compression (e.g. lz4hc,12)")
    pack_group.add_argument(
        "--payload-compression",
        choices=("fast-xz", "xz", "bz2", "none"),
        default=None,
        help="Payload compression for rust payload-gen",
    )
    pack_group.add_argument(
        "--ext4",
        dest="repack_with_ext4",
        action="store_true",
        default=None,
        help="Repack partitions with EXT4 instead of EROFS",
    )
    pack_group.add_argument(
        "--no-encrypt",
        dest="remove_data_encryption",
        action="store_true",
        default=None,
        help="Remove data encryption from fstab",
    )
    pack_group.add_argument("--pack-jobs", default=None, help="Parallel partition packing jobs ('auto' or 1..32)")
    pack_group.add_argument("--patch-jobs", default=None, help="Parallel APK/JAR patching jobs ('auto' or 1..32)")

    # Kernel overrides
    kernel_group = parser.add_argument_group("Kernel & boot images")
    kernel_group.add_argument("--kernel-tag", dest="kernel_release_tag", default=None, help="Kernel GitHub release tag")
    kernel_group.add_argument("--custom-kernel", default=None, help="Local custom kernel (AnyKernel3 zip/Image/boot.img)")
    kernel_group.add_argument("--custom-recovery", default=None, help="Local custom recovery.img")
    kernel_group.add_argument("--custom-dtbo", default=None, help="Local custom dtbo.img")
    kernel_group.add_argument("--custom-vendor-boot", default=None, help="Local custom vendor_boot.img")

    # Pipeline control
    pipe_group = parser.add_argument_group("Pipeline & utilities")
    pipe_group.add_argument(
        "--stages",
        default=None,
        help="Comma-separated list of stages to run (e.g. fetch,extract,pack)",
    )
    pipe_group.add_argument(
        "--list-stages",
        action="store_true",
        help="List all pipeline stages and their availability, then exit",
    )
    pipe_group.add_argument(
        "--fetch-tools",
        default=None,
        help="Pre-fetch on-demand tools into assets/tools/ (comma-separated: apktool,apkeditor,smali,ksud or 'all')",
    )
    pipe_group.add_argument(
        "--dump-config",
        action="store_true",
        help="Print resolved PortConfig as JSON and exit",
    )
    return parser


def _default_work_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def _extract_cli_overrides(ns: argparse.Namespace) -> dict[str, Any]:
    override_keys = (
        "base_rom_url",
        "port_rom_url",
        "second_port_rom_url",
        "pack_method",
        "ota_engine",
        "erofs_compression",
        "payload_compression",
        "repack_with_ext4",
        "remove_data_encryption",
        "pack_jobs",
        "patch_jobs",
        "kernel_release_tag",
        "custom_kernel",
        "custom_recovery",
        "custom_dtbo",
        "custom_vendor_boot",
    )
    return {k: getattr(ns, k) for k in override_keys if getattr(ns, k) is not None}


def _fetch_requested_tools(spec: str, assets_dir: Path) -> None:
    items = [s.strip().lower() for s in spec.split(",") if s.strip()]
    if "all" in items:
        items = ["apktool", "apkeditor", "smali", "ksud"]
    for item in items:
        if item == "apktool":
            print(f"apktool: {ensure_apktool(assets_dir)}")
        elif item == "apkeditor":
            print(f"apkeditor: {ensure_apkeditor(assets_dir)}")
        elif item in {"smali", "baksmali"}:
            s, b = ensure_smali(assets_dir)
            print(f"smali: {s}\nbaksmali: {b}")
        elif item == "ksud":
            print(f"ksud: {ensure_ksud(assets_dir)}")
        else:
            raise ValueError(f"Unknown tool in --fetch-tools: {item!r}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)

    work_dir = (ns.work_dir or _default_work_dir()).resolve()
    toml_path = ns.config if ns.config is not None else (work_dir / "port.toml")

    config = PortConfig.load(
        toml_path=toml_path if toml_path.is_file() else None,
        cli_overrides=_extract_cli_overrides(ns),
    )

    if ns.dump_config:
        print(json.dumps(config.to_dict(), indent=2))
        return 0

    if ns.list_stages:
        for name, stage in discover_stages():
            status = "ready" if stage is not None else "unimplemented"
            desc = f" - {stage.description}" if (stage and stage.description) else ""
            print(f"{name:16s} [{status}]{desc}")
        return 0

    ctx = PortContext.from_work_dir(work_dir, config=config)

    if ns.fetch_tools:
        _fetch_requested_tools(ns.fetch_tools, ctx.assets_dir)
        return 0

    selected = [s.strip() for s in ns.stages.split(",") if s.strip()] if ns.stages else None
    run_stages(ctx, selected=selected, skip_missing=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
