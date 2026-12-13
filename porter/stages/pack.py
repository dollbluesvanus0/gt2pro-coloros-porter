"""Pack stage: repack EROFS/EXT4 partitions and build OTA or fastboot release packages."""

from __future__ import annotations

import datetime
import os
import re
import shutil
import subprocess
import time
import zipfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import sha256_file, verify_zip
from porter.stages.extract import GT2PRO_SUPER_SIZE
from porter.tools.fs_patch import patch_file_contexts, patch_fs_config

_EROFS_COMP_RE = re.compile(r"^[A-Za-z0-9,._-]+$")
_FIXED_TIMESTAMP = "1648635685"
_SKIP_DIRS = frozenset({"config", "firmware-update", "META", "META-INF"})
_BOOT_FIRMWARE_IMAGES: tuple[str, ...] = (
    "boot.img",
    "init_boot.img",
    "vendor_boot.img",
    "dtbo.img",
    "recovery.img",
    "vbmeta.img",
    "vbmeta_system.img",
    "vbmeta_vendor.img",
)
_MIN_EXT4_MARGIN_BYTES = 32 * 1024 * 1024  # 32 MiB
_DSU_CORE_PARTITIONS = frozenset({"system", "system_ext", "product", "vendor", "odm"})


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            fp = Path(root) / fname
            try:
                if not fp.is_symlink():
                    total += fp.stat().st_size
            except OSError:
                continue
    return total


def _ensure_fs_configs(images_dir: Path, part: str) -> tuple[Path, Path]:
    cfg_dir = images_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    fs_cfg = cfg_dir / f"{part}_fs_config"
    file_ctx = cfg_dir / f"{part}_file_contexts"
    if not fs_cfg.is_file():
        fs_cfg.write_text(f"/ 0 0 0755\n{part} 0 0 0755\n", encoding="utf-8")
    if not file_ctx.is_file():
        file_ctx.write_text(
            f"/ u:object_r:system_file:s0\n/{part}(/.*)? u:object_r:system_file:s0\n",
            encoding="utf-8",
        )
    return fs_cfg, file_ctx


def _sync_partition_fs_metadata(
    ctx: PortContext,
    src_dir: Path,
    fs_cfg: Path,
    file_ctx: Path,
) -> None:
    """Ensure every file/dir inside ``src_dir`` has entries in fs_config and file_contexts."""
    try:
        ctx.run_rust_tool(
            "rom-fs-patcher",
            "patch-all",
            str(src_dir),
            str(fs_cfg),
            str(file_ctx),
            check=True,
            quiet=True,
        )
        return
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        ctx.log(
            f"rom-fs-patcher unavailable for {src_dir.name} ({exc}); falling back to Python fs_patch",
            level="DEBUG",
        )
    patch_fs_config(src_dir, fs_cfg)
    patch_file_contexts(src_dir, file_ctx)


def _pack_partition_erofs(
    part: str,
    src_dir: Path,
    out_img: Path,
    fs_cfg: Path,
    file_ctx: Path,
    ctx: PortContext,
    *,
    workers: int,
) -> Path:
    comp = ctx.config.erofs_compression.strip()
    if not _EROFS_COMP_RE.fullmatch(comp):
        raise ValueError(f"Invalid erofs_compression format: {comp!r}")

    mkfs_erofs = ctx.resolve_tool("mkfs.erofs")
    tmp_img = out_img.with_name(f"{out_img.name}.tmp")
    tmp_img.unlink(missing_ok=True)

    try:
        ctx.run_cmd(
            [
                mkfs_erofs,
                f"--workers={workers}",
                f"-z{comp}",
                "--mount-point",
                part,
                "--fs-config-file",
                fs_cfg,
                "--file-contexts",
                file_ctx,
                "-T",
                _FIXED_TIMESTAMP,
                tmp_img,
                src_dir,
            ],
            check=True,
        )
        tmp_img.replace(out_img)
    except Exception:
        tmp_img.unlink(missing_ok=True)
        raise
    return out_img


def _pack_partition_ext4(
    part: str,
    src_dir: Path,
    out_img: Path,
    fs_cfg: Path,
    file_ctx: Path,
    ctx: PortContext,
) -> Path:
    mke2fs = ctx.resolve_tool("mke2fs")
    e2fsdroid = ctx.resolve_tool("e2fsdroid")

    raw_size = _dir_size_bytes(src_dir)
    margin = max(raw_size * 15 // 100, _MIN_EXT4_MARGIN_BYTES)
    total_size = ((raw_size + margin + 4095) // 4096) * 4096
    blocks = max(total_size // 4096, 1)

    tmp_img = out_img.with_name(f"{out_img.name}.tmp")
    tmp_img.unlink(missing_ok=True)

    try:
        ctx.run_cmd(
            [
                mke2fs,
                "-t",
                "ext4",
                "-b",
                "4096",
                "-L",
                part,
                "-O",
                "^has_journal",
                "-E",
                "hash_seed=0",
                tmp_img,
                str(blocks),
            ],
            check=True,
        )
        ctx.run_cmd(
            [
                e2fsdroid,
                "-e",
                "-T",
                _FIXED_TIMESTAMP,
                "-C",
                fs_cfg,
                "-S",
                file_ctx,
                "-f",
                src_dir,
                "-a",
                f"/{part}",
                tmp_img,
            ],
            check=True,
        )
        tmp_img.replace(out_img)
    except Exception:
        tmp_img.unlink(missing_ok=True)
        raise
    return out_img


def _discover_pack_partitions(ctx: PortContext) -> list[str]:
    """Return sorted list of unpacked partition directories under ``ctx.port_images``."""
    if not ctx.port_images.is_dir():
        return []
    parts = [
        entry.name
        for entry in sorted(ctx.port_images.iterdir())
        if entry.is_dir() and entry.name not in _SKIP_DIRS
    ]
    return parts


def _pack_all_partitions(ctx: PortContext, partitions: Sequence[str]) -> list[Path]:
    """Pack all partition directories concurrently into ``<part>.img`` files."""
    if not partitions:
        return []

    jobs = max(1, ctx.config.resolve_pack_jobs())
    erofs_workers = max(1, (os.cpu_count() or 2) // jobs)

    def _worker(part: str) -> Path:
        src_dir = ctx.port_images / part
        out_img = ctx.port_images / f"{part}.img"
        fs_cfg, file_ctx = _ensure_fs_configs(ctx.port_images, part)
        _sync_partition_fs_metadata(ctx, src_dir, fs_cfg, file_ctx)
        if ctx.config.repack_with_ext4:
            ctx.log(f"Packing {part}.img (EXT4)...", level="INFO")
            return _pack_partition_ext4(part, src_dir, out_img, fs_cfg, file_ctx, ctx)
        ctx.log(
            f"Packing {part}.img (EROFS {ctx.config.erofs_compression}, workers={erofs_workers})...",
            level="INFO",
        )
        return _pack_partition_erofs(
            part, src_dir, out_img, fs_cfg, file_ctx, ctx, workers=erofs_workers
        )

    packed: list[Path] = []
    with ThreadPoolExecutor(max_workers=min(jobs, len(partitions))) as pool:
        futures = [pool.submit(_worker, part) for part in partitions]
        for fut in as_completed(futures):
            packed.append(fut.result())

    return sorted(packed)


def _stage_boot_firmware_images(ctx: PortContext) -> list[str]:
    """Ensure boot/firmware images from ``base_images`` are present in ``port_images``."""
    staged: list[str] = []
    for img_name in _BOOT_FIRMWARE_IMAGES:
        port_img = ctx.port_images / img_name
        base_img = ctx.base_images / img_name
        if not port_img.is_file() and base_img.is_file():
            shutil.copy2(base_img, port_img)
        if port_img.is_file():
            staged.append(port_img.stem)
    return staged


def _build_package_stem(ctx: PortContext, prefix: str) -> str:
    device = ctx.base_product_device or ctx.base_device or "RMX3300"
    ver = ctx.port_os_version or ctx.port_android_version or "ColorOS"
    safe_ver = re.sub(r"[^A-Za-z0-9._-]+", "_", ver).strip("_") or "ColorOS"
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M")
    region = ctx.regionmark or "CN"
    return f"{prefix}-{device}-{safe_ver}-{ts}-{region}"


def _write_ota_metadata(ctx: PortContext, metadata_path: Path) -> None:
    pre_device = ctx.config.ota_pre_device.strip() or "RED8ACL1"
    post_build = ctx.port_os_version or f"{pre_device}-user-{ctx.port_android_version or '16'}"
    post_ts = str(int(time.time()))
    lines = [
        "ota-required-cache=0",
        "ota-type=AB",
        f"post-build={post_build}",
        f"post-build-incremental={post_ts}",
        f"post-sdk-level={ctx.port_android_sdk}",
        f"post-timestamp={post_ts}",
        f"pre-device={pre_device}",
    ]
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _resolve_otatools_dir(ctx: PortContext) -> Path:
    """Return ``otatools`` directory under ``ctx.work_dir`` or repo root."""
    candidate = ctx.work_dir / "otatools"
    if candidate.is_dir():
        return candidate
    repo_candidate = Path(__file__).resolve().parents[2] / "otatools"
    if repo_candidate.is_dir():
        return repo_candidate
    return candidate


def _write_dynamic_partitions_info(
    ctx: PortContext,
    logical_parts: Sequence[str],
    dyn_info_path: Path,
) -> None:
    super_size = ctx.super_size or GT2PRO_SUPER_SIZE
    group_size = max(super_size - 1048576, 0)
    lines = [
        f"super_partition_size={super_size}",
        "super_partition_groups=qti_dynamic_partitions",
        f"super_qti_dynamic_partitions_group_size={group_size}",
        f"super_qti_dynamic_partitions_partition_list={' '.join(logical_parts)}",
        f"virtual_ab={'true' if ctx.is_ab_device else 'false'}",
        "virtual_ab_compression=true",
    ]
    dyn_info_path.parent.mkdir(parents=True, exist_ok=True)
    dyn_info_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _sign_ota_zip(
    ctx: PortContext,
    unsigned_zip: Path,
    out_zip: Path,
    *,
    otatools_dir: Path | None = None,
) -> bool:
    """Whole-file sign an A/B OTA ZIP with AOSP ``signapk.jar`` + testkeys."""
    ota_dir = otatools_dir if otatools_dir is not None else _resolve_otatools_dir(ctx)
    signapk_jar = ota_dir / "framework" / "signapk.jar"
    lib64_dir = ota_dir / "lib64"
    cert_pem = ota_dir / "key" / "testkey.x509.pem"
    key_pk8 = ota_dir / "key" / "testkey.pk8"
    java_bin = shutil.which("java")

    if not (
        unsigned_zip.is_file()
        and signapk_jar.is_file()
        and cert_pem.is_file()
        and key_pk8.is_file()
        and java_bin
    ):
        return False

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    out_zip.unlink(missing_ok=True)
    env = dict(os.environ)
    existing_ld = env.get("LD_LIBRARY_PATH", "")
    env["LD_LIBRARY_PATH"] = f"{lib64_dir}:{existing_ld}" if existing_ld else str(lib64_dir)

    ctx.log(f"Signing OTA ZIP with signapk.jar -> {out_zip.name}...", level="INFO")
    ctx.run_cmd(
        [
            java_bin,
            "-Xmx2048m",
            f"-Djava.library.path={lib64_dir}",
            "-jar",
            signapk_jar,
            "-w",
            cert_pem,
            key_pk8,
            unsigned_zip,
            out_zip,
        ],
        env=env,
        check=True,
    )
    return out_zip.is_file() and out_zip.stat().st_size > 0


def _pack_ota_zip(ctx: PortContext, logical_parts: Sequence[str]) -> Path:
    """Generate and sign an A/B OTA ZIP via ``coloros-tools payload-gen`` + ``signapk.jar``."""
    boot_parts = _stage_boot_firmware_images(ctx)
    all_parts = list(dict.fromkeys([*logical_parts, *boot_parts]))
    # Include only partitions whose .img exists
    available_parts = [p for p in all_parts if (ctx.port_images / f"{p}.img").is_file()]
    if not available_parts:
        raise RuntimeError(f"No partition .img files found in {ctx.port_images} for OTA generation")

    ota_stage_dir = ctx.build_dir / "ota_meta"
    metadata_file = ota_stage_dir / "metadata"
    dyn_info_file = ota_stage_dir / "dynamic_partitions_info.txt"
    _write_ota_metadata(ctx, metadata_file)
    _write_dynamic_partitions_info(ctx, logical_parts, dyn_info_file)

    out_zip = ctx.out_dir / f"{_build_package_stem(ctx, 'ota_full')}.zip"
    unsigned_zip = out_zip.with_name(f"{out_zip.name}.unsigned.zip")
    unsigned_zip.unlink(missing_ok=True)
    cpus = os.cpu_count() or 2

    otatools_dir = _resolve_otatools_dir(ctx)
    key_pk8 = otatools_dir / "key" / "testkey.pk8"

    ctx.log(
        f"Generating OTA ZIP via coloros-tools payload-gen "
        f"(compression={ctx.config.payload_compression}, pre_device={ctx.config.ota_pre_device})...",
        level="INFO",
    )
    pg_args: list[str | Path] = [
        "generate",
        "--images-dir",
        ctx.port_images,
        "--partitions",
        ",".join(available_parts),
    ]
    if key_pk8.is_file():
        pg_args.extend(["--private-key", key_pk8])
    pg_args.extend(
        [
            "--compression",
            ctx.config.payload_compression,
            "--major-version",
            "2",
            "--minor-version",
            "0",
            "--threads",
            str(cpus),
            "--ota-zip",
            unsigned_zip,
            "--metadata-file",
            metadata_file,
            "--dynamic-partitions-info",
            dyn_info_file,
        ]
    )

    try:
        ctx.run_rust_tool("payload-gen", *pg_args, check=True)
        if not _sign_ota_zip(ctx, unsigned_zip, out_zip, otatools_dir=otatools_dir):
            ctx.log(
                "signapk.jar or Java unavailable; keeping unsigned OTA ZIP (recovery signature check may fail)",
                level="WARN",
            )
            unsigned_zip.replace(out_zip)
    finally:
        unsigned_zip.unlink(missing_ok=True)
    return out_zip


def _pack_fastboot_zip(ctx: PortContext, logical_parts: Sequence[str]) -> Path:
    """Build ``super.img`` via ``lpmake``, compress to ``super.zst``, and bundle flash ZIP."""
    lpmake = ctx.resolve_tool("lpmake")
    zstd = ctx.resolve_tool("zstd")

    super_size = ctx.super_size or GT2PRO_SUPER_SIZE
    super_img = ctx.port_images / "super.img"
    super_zst = ctx.build_dir / "portrom" / "super.zst"
    super_zst.parent.mkdir(parents=True, exist_ok=True)

    if ctx.is_ab_device:
        lp_cmd: list[str | Path] = [
            lpmake,
            "-F",
            "--virtual-ab",
            "--output",
            super_img,
            "--metadata-size",
            "65536",
            "--super-name",
            "super",
            "--metadata-slots",
            "3",
            "--device",
            f"super:{super_size}",
            f"--group=qti_dynamic_partitions_a:{super_size}",
            f"--group=qti_dynamic_partitions_b:{super_size}",
        ]
        for part in logical_parts:
            img_path = ctx.port_images / f"{part}.img"
            if not img_path.is_file():
                continue
            subsize = img_path.stat().st_size
            lp_cmd.extend(
                [
                    "--partition",
                    f"{part}_a:none:{subsize}:qti_dynamic_partitions_a",
                    "--image",
                    f"{part}_a={img_path}",
                    "--partition",
                    f"{part}_b:none:0:qti_dynamic_partitions_b",
                ]
            )
    else:
        lp_cmd = [
            lpmake,
            "-F",
            "--output",
            super_img,
            "--metadata-size",
            "65536",
            "--super-name",
            "super",
            "--metadata-slots",
            "2",
            "--block-size",
            "4096",
            "--device",
            f"super:{super_size}",
            f"--group=qti_dynamic_partitions:{super_size}",
        ]
        for part in logical_parts:
            img_path = ctx.port_images / f"{part}.img"
            if not img_path.is_file():
                continue
            subsize = img_path.stat().st_size
            lp_cmd.extend(
                [
                    "--partition",
                    f"{part}:none:{subsize}:qti_dynamic_partitions",
                    "--image",
                    f"{part}={img_path}",
                ]
            )

    ctx.log(f"Building super.img ({super_size} bytes) via lpmake...", level="INFO")
    ctx.run_cmd(lp_cmd, check=True)

    ctx.log("Compressing super.img -> super.zst via zstd...", level="INFO")
    ctx.run_cmd([zstd, "-T0", "-f", super_img, "-o", super_zst], check=True)

    _stage_boot_firmware_images(ctx)
    out_zip = ctx.out_dir / f"{_build_package_stem(ctx, 'fastboot')}.zip"
    device_code = ctx.base_product_device or ctx.base_device or "RMX3300"
    flash_dir = ctx.bin_dir / "flash"

    ctx.log(f"Bundling fastboot package: {out_zip.name}", level="INFO")
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_STORED) as zf:
        if super_zst.is_file():
            zf.write(super_zst, arcname="super.zst")

        # Bundle flash scripts from bin/flash/*
        if flash_dir.is_dir():
            for script_file in sorted(flash_dir.rglob("*")):
                if not script_file.is_file():
                    continue
                rel = script_file.relative_to(flash_dir)
                if script_file.name == "update-binary":
                    zf.write(script_file, arcname="META-INF/com/google/android/update-binary")
                elif script_file.suffix in {".sh", ".bat"}:
                    content = script_file.read_text(encoding="utf-8", errors="replace")
                    content = content.replace("device_code", device_code)
                    zf.writestr(rel.as_posix(), content.encode("utf-8"))
                else:
                    zf.write(script_file, arcname=rel.as_posix())

        # Bundle boot & firmware images
        boot_img = ctx.port_images / "boot.img"
        if boot_img.is_file():
            zf.write(boot_img, arcname="boot_official.img")
        boot_ksu = ctx.port_images / "boot_ksu.img"
        if boot_ksu.is_file():
            zf.write(boot_ksu, arcname="boot_ksu.img")

        for fw_name in ("dtbo.img", "vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img", "vendor_boot.img", "recovery.img"):
            fw_path = ctx.port_images / fw_name
            if fw_path.is_file():
                zf.write(fw_path, arcname=f"firmware-update/{fw_name}")

    return out_zip


def _select_dsu_partitions(images_dir: Path, logical_parts: Sequence[str]) -> list[str]:
    """Return sorted DSU partition names (``my_*``, ``system``, ``system_ext``, ``product``, ``vendor``, ``odm``)."""
    candidates = set(logical_parts) | {
        p.stem for p in images_dir.glob("*.img") if p.is_file()
    }
    selected = [
        part
        for part in sorted(candidates)
        if (part in _DSU_CORE_PARTITIONS or part.startswith("my_"))
        and (images_dir / f"{part}.img").is_file()
    ]
    return selected


def _pack_dsu_zip(ctx: PortContext, logical_parts: Sequence[str]) -> Path | None:
    """Bundle DSU-compatible partition images into ``out/dsu.zip``."""
    dsu_parts = _select_dsu_partitions(ctx.port_images, logical_parts)
    if not dsu_parts:
        ctx.log("No DSU partition images found; skipping dsu.zip", level="WARN")
        return None

    dsu_zip = ctx.out_dir / "dsu.zip"
    dsu_zip.unlink(missing_ok=True)
    ctx.log(
        f"Packaging DSU archive {dsu_zip.name} ({len(dsu_parts)} partitions: {', '.join(dsu_parts)})...",
        level="INFO",
    )
    with zipfile.ZipFile(dsu_zip, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
        for part in dsu_parts:
            zf.write(ctx.port_images / f"{part}.img", arcname=f"{part}.img")
    return dsu_zip


def _write_sha256sums(out_dir: Path, packages: Sequence[Path]) -> Path:
    sums_path = out_dir / "SHA256SUMS"
    lines = [f"{sha256_file(pkg)}  {pkg.name}" for pkg in packages]
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sums_path


@dataclass(frozen=True)
class PackStage:
    """Pack modified partitions and assemble verified OTA/fastboot + DSU ZIPs + SHA256SUMS."""

    name: str = "pack"
    description: str = "Repack partitions and build verified OTA/fastboot and DSU packages"

    def run(self, ctx: PortContext) -> None:
        ctx.ensure_dirs()

        method = ctx.config.pack_method.strip().lower()
        if method not in {"ota", "fastboot", "dsu"}:
            raise ValueError(f"Unsupported pack_method: {method!r}")

        logical_parts = _discover_pack_partitions(ctx)
        parts_to_pack = (
            [p for p in logical_parts if p in _DSU_CORE_PARTITIONS or p.startswith("my_")]
            if method == "dsu"
            else list(logical_parts)
        )
        if parts_to_pack:
            _pack_all_partitions(ctx, parts_to_pack)

        if method == "ota":
            out_zip = _pack_ota_zip(ctx, parts_to_pack)
        elif method == "fastboot":
            out_zip = _pack_fastboot_zip(ctx, parts_to_pack)
        else:
            dsu_zip = _pack_dsu_zip(ctx, parts_to_pack)
            if dsu_zip is None:
                raise RuntimeError("No DSU partition images found to build dsu.zip")
            out_zip = dsu_zip

        packages: list[Path] = [out_zip]
        if method != "dsu" and ctx.config.pack_dsu:
            dsu_zip = _pack_dsu_zip(ctx, parts_to_pack)
            if dsu_zip is not None:
                packages.append(dsu_zip)

        for pkg in packages:
            verify_zip(pkg)
        sums_file = _write_sha256sums(ctx.out_dir, packages)
        ctx.extra["output_packages"] = packages
        ctx.extra["sha256sums"] = sums_file
        ctx.log(
            f"Package(s) ready: {', '.join(str(p) for p in packages)} (checksums: {sums_file})",
            level="INFO",
        )


STAGE = PackStage()
