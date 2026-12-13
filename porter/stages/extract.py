"""Extract stage: unpack payload/raw images, merge donor partitions, and detect ROM metadata."""

from __future__ import annotations

import shutil
import zipfile
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from porter.config import DEFAULT_PORT_PARTS
from porter.context import PortContext

BASE_KEEP_PARTITIONS: tuple[str, ...] = ("vendor", "odm", "vendor_dlkm")
DONOR_PARTITIONS: tuple[str, ...] = DEFAULT_PORT_PARTS

GT2PRO_SUPER_SIZE = 11274289152
GT2PRO_DEVICES: frozenset[str] = frozenset({"RE547F", "RED8ACL1", "RMX3300", "RMX3301"})

_SPARSE_MAGIC = b"\x3a\xff\x26\xed"  # 0xED26FF3A little-endian at offset 0
_EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"  # 0xE0F5E1E2 little-endian at offset 1024
_EXT4_MAGIC = b"\x53\xef"  # 0xEF53 little-endian at offset 1080 (1024 + 56)

_MAX_UNPACK_WORKERS = 4


def detect_image_fs(img_path: Path) -> str:
    """Return ``'sparse'``, ``'erofs'``, ``'ext4'``, or ``'unknown'`` by magic header."""
    with img_path.open("rb") as fh:
        header = fh.read(1088)
    if len(header) >= 4 and header[:4] == _SPARSE_MAGIC:
        return "sparse"
    if len(header) >= 1028 and header[1024:1028] == _EROFS_MAGIC:
        return "erofs"
    if len(header) >= 1082 and header[1080:1082] == _EXT4_MAGIC:
        return "ext4"
    return "unknown"


def _zip_contains_payload(zip_path: Path) -> bool:
    with zipfile.ZipFile(zip_path, "r") as zf:
        return any(Path(name).name == "payload.bin" for name in zf.namelist())


def _extract_images_from_zip(
    zip_path: Path,
    out_dir: Path,
    ctx: PortContext,
    *,
    partitions: Sequence[str] | None = None,
) -> list[Path]:
    """Extract ``payload.bin`` via ``payload-extract`` or raw ``.img`` files from ``zip_path``."""
    out_dir.mkdir(parents=True, exist_ok=True)

    if _zip_contains_payload(zip_path):
        payload_extract = ctx.resolve_tool("payload-extract")
        selected_parts: list[str] | None = None
        if partitions:
            res = ctx.run_cmd(
                [payload_extract, "list", zip_path],
                check=False,
                capture_output=True,
                quiet=True,
            )
            if res.returncode == 0 and res.stdout:
                available = {
                    line.strip().split()[0]
                    for line in res.stdout.splitlines()
                    if line.strip() and not line.strip().startswith(("Partition", "-", "="))
                }
                filtered = [p for p in partitions if p in available]
                if filtered:
                    selected_parts = filtered

        cmd: list[str | Path] = [payload_extract, "extract"]
        if selected_parts:
            cmd.extend(["-p", ",".join(selected_parts)])
        cmd.extend(["-o", out_dir, zip_path])
        ctx.run_cmd(cmd, check=True)
    else:
        wanted = set(partitions) if partitions else None
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                fname = Path(member.filename).name
                if not fname.endswith(".img"):
                    continue
                part_name = fname[:-4]
                if wanted is not None and part_name not in wanted:
                    continue
                dest = out_dir / fname
                with zf.open(member, "r") as src, dest.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)

    return sorted(out_dir.glob("*.img"))


def _unpack_single_image(img_path: Path, target_dir: Path, ctx: PortContext) -> tuple[str, str]:
    """Unpack one EROFS or EXT4 partition image (converting Android sparse images first)."""
    part_name = img_path.stem
    fs_type = detect_image_fs(img_path)

    if fs_type == "sparse":
        simg2img = ctx.resolve_tool("simg2img")
        raw_path = img_path.with_suffix(".raw.img")
        ctx.run_cmd([simg2img, img_path, raw_path], check=True)
        raw_path.replace(img_path)
        fs_type = detect_image_fs(img_path)

    if fs_type == "erofs":
        extract_erofs = ctx.resolve_tool("extract.erofs")
        ctx.run_cmd([extract_erofs, "-x", "-i", img_path, "-o", target_dir], check=True)
        return (part_name, "erofs")

    if fs_type == "ext4":
        part_out = target_dir / part_name
        part_out.mkdir(parents=True, exist_ok=True)
        seven_z = shutil.which("7z")
        if seven_z:
            ctx.run_cmd([seven_z, "x", "-y", f"-o{part_out}", img_path], check=True)
        else:
            imjtool = ctx.resolve_tool("imjtool")
            ctx.run_cmd([imjtool, img_path, "extract"], cwd=part_out, check=True)
        return (part_name, "ext4")

    return (part_name, fs_type)


def _unpack_images_concurrently(
    images: Iterable[Path],
    target_dir: Path,
    ctx: PortContext,
    *,
    allowed_names: set[str] | None = None,
) -> dict[str, str]:
    """Unpack filesystem images in ``target_dir`` using up to 4 worker threads."""
    jobs = [
        img
        for img in images
        if img.is_file() and (allowed_names is None or img.stem in allowed_names)
    ]
    if not jobs:
        return {}

    results: dict[str, str] = {}
    workers = min(_MAX_UNPACK_WORKERS, len(jobs))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(_unpack_single_image, img, target_dir, ctx): img.stem
            for img in jobs
        }
        for fut in as_completed(future_map):
            part_name, fs_type = fut.result()
            results[part_name] = fs_type
    return results


def _copy_partition_tree(part_name: str, src_root: Path, dst_root: Path) -> bool:
    """Copy an unpacked partition directory and its fs_config/file_contexts into ``dst_root``."""
    src_dir = src_root / part_name
    if not src_dir.is_dir():
        return False

    dst_dir = dst_root / part_name
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    shutil.copytree(src_dir, dst_dir, symlinks=True)

    src_cfg = src_root / "config"
    dst_cfg = dst_root / "config"
    dst_cfg.mkdir(parents=True, exist_ok=True)
    for suffix in ("_fs_config", "_file_contexts"):
        cfg_file = src_cfg / f"{part_name}{suffix}"
        if cfg_file.is_file():
            shutil.copy2(cfg_file, dst_cfg / cfg_file.name)
    return True


def parse_build_prop(prop_path: Path) -> dict[str, str]:
    """Parse key=value pairs from an Android ``build.prop`` file."""
    props: dict[str, str] = {}
    if not prop_path.is_file():
        return props
    for raw_line in prop_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        props[key.strip()] = value.strip()
    return props


def _collect_props(root: Path, candidates: Sequence[str]) -> dict[str, str]:
    """Merge properties from candidate ``build.prop`` paths (earlier paths take precedence)."""
    merged: dict[str, str] = {}
    for rel in reversed(candidates):
        prop_file = root / rel
        if prop_file.is_file():
            merged.update(parse_build_prop(prop_file))
    return merged


def resolve_super_size(*device_names: str) -> int:
    """Return known ``super`` partition size in bytes for Realme GT 2 Pro devices."""
    for name in device_names:
        norm = name.strip().upper()
        if norm in GT2PRO_DEVICES:
            return GT2PRO_SUPER_SIZE
    return 0


def _first_non_generic(values: Sequence[str | None]) -> str:
    """Return the first non-empty string preferring concrete device names over ``'ossi'``."""
    fallback = ""
    for val in values:
        cleaned = (val or "").strip()
        if not cleaned:
            continue
        if cleaned.lower() != "ossi":
            return cleaned
        if not fallback:
            fallback = cleaned
    return fallback


def detect_rom_metadata(ctx: PortContext) -> None:
    """Populate ROM metadata fields on ``ctx`` from unpacked base/port ``build.prop`` files."""
    manifest_props = parse_build_prop(ctx.base_images / "my_manifest" / "build.prop")
    base_sys_props = _collect_props(
        ctx.base_images,
        ("system/system/build.prop", "system/build.prop"),
    )
    base_vendor_props = _collect_props(
        ctx.base_images,
        ("odm/build.prop", "odm/etc/build.prop", "vendor/build.prop"),
    )
    port_props = _collect_props(
        ctx.port_images,
        (
            "system/system/build.prop",
            "system/build.prop",
            "my_manifest/build.prop",
            "my_product/build.prop",
            "my_region/build.prop",
            "product/etc/build.prop",
            "system_ext/etc/build.prop",
        ),
    )

    base_dev = _first_non_generic(
        (
            manifest_props.get("ro.product.device"),
            manifest_props.get("ro.product.vendor.device"),
            base_vendor_props.get("ro.product.odm.device"),
            base_vendor_props.get("ro.product.vendor.device"),
            base_vendor_props.get("ro.product.device"),
            base_sys_props.get("ro.product.system.device"),
            base_sys_props.get("ro.product.device"),
        )
    )
    if base_dev:
        ctx.base_device = base_dev

    base_model = _first_non_generic(
        (
            manifest_props.get("ro.product.model"),
            manifest_props.get("ro.product.vendor.model"),
            base_vendor_props.get("ro.product.odm.model"),
            base_vendor_props.get("ro.product.vendor.model"),
            base_vendor_props.get("ro.product.model"),
            base_sys_props.get("ro.product.system.model"),
            base_sys_props.get("ro.product.model"),
        )
    )
    if base_model:
        ctx.base_product_device = base_model

    base_ver = (
        base_sys_props.get("ro.build.version.release")
        or base_sys_props.get("ro.system.build.version.release")
        or base_vendor_props.get("ro.vendor.build.version.release")
        or base_vendor_props.get("ro.build.version.release")
    )
    if base_ver:
        ctx.base_android_version = base_ver

    base_sdk = (
        base_sys_props.get("ro.system.build.version.sdk")
        or base_sys_props.get("ro.build.version.sdk")
        or base_vendor_props.get("ro.vendor.build.version.sdk")
        or base_vendor_props.get("ro.build.version.sdk")
    )
    if base_sdk and base_sdk.isdigit():
        ctx.base_android_sdk = int(base_sdk)

    port_dev = (
        port_props.get("ro.product.system.device")
        or port_props.get("ro.product.device")
    )
    if port_dev:
        ctx.port_device = port_dev

    port_sdk = (
        port_props.get("ro.system.build.version.sdk")
        or port_props.get("ro.build.version.sdk")
    )
    if port_sdk and port_sdk.isdigit():
        ctx.port_android_sdk = int(port_sdk)

    port_ver = (
        port_props.get("ro.system.build.version.release")
        or port_props.get("ro.build.version.release")
    )
    if port_ver:
        ctx.port_android_version = port_ver

    port_os = (
        port_props.get("ro.build.version.oplusrom.display")
        or port_props.get("ro.build.version.oplusrom")
        or port_props.get("ro.build.display.id")
    )
    if port_os:
        ctx.port_os_version = port_os

    region = (
        port_props.get("ro.vendor.oplus.regionmark")
        or port_props.get("ro.oplus.regionmark")
        or port_props.get("ro.product.locale.region")
    )
    if region:
        ctx.regionmark = region

    # 64-bit only detection
    abilist32 = port_props.get("ro.product.cpu.abilist32")
    zygote = port_props.get("ro.zygote", "")
    if abilist32 is not None:
        ctx.is_64bit_only = len(abilist32.strip()) == 0
    elif zygote:
        ctx.is_64bit_only = zygote.strip() == "zygote64"

    detected_super = resolve_super_size(
        ctx.base_device,
        ctx.base_product_device,
        ctx.config.ota_pre_device,
    )
    if detected_super:
        ctx.super_size = detected_super


@dataclass(frozen=True)
class ExtractStage:
    """Extract ROM archives, unpack EROFS/EXT4 images, merge partitions, and detect metadata."""

    name: str = "extract"
    description: str = "Extract ROM images, merge donor partitions, and detect metadata"

    def run(self, ctx: PortContext) -> None:
        base_zip = ctx.extra.get("base_zip")
        port_zip = ctx.extra.get("port_zip")
        second_zip = ctx.extra.get("second_zip")

        if base_zip is None:
            candidate = ctx.build_dir / "inputs" / "base.zip"
            if candidate.is_file():
                base_zip = candidate
        if port_zip is None:
            candidate = ctx.build_dir / "inputs" / "port.zip"
            if candidate.is_file():
                port_zip = candidate
        if second_zip is None:
            candidate = ctx.build_dir / "inputs" / "second.zip"
            if candidate.is_file():
                second_zip = candidate

        if not base_zip or not Path(base_zip).is_file():
            raise FileNotFoundError(f"Base ROM archive not found: {base_zip}")
        if not port_zip or not Path(port_zip).is_file():
            raise FileNotFoundError(f"Port ROM archive not found: {port_zip}")

        base_zip_path = Path(base_zip)
        port_zip_path = Path(port_zip)

        ctx.ensure_dirs()

        # 1. Extract base ROM images & unpack base vendor/odm/vendor_dlkm (+ metadata/VNDK partitions)
        ctx.log(f"Extracting base ROM: {base_zip_path.name}", level="INFO")
        base_imgs = _extract_images_from_zip(base_zip_path, ctx.base_images, ctx)
        base_unpack_set = set(BASE_KEEP_PARTITIONS) | {"my_manifest", "my_product", "system_ext", "system"}
        _unpack_images_concurrently(base_imgs, ctx.base_images, ctx, allowed_names=base_unpack_set)

        # 2. Extract donor ROM images & unpack donor partitions
        donor_list = list(dict.fromkeys([*DONOR_PARTITIONS, *ctx.config.port_parts]))
        ctx.log(f"Extracting port ROM: {port_zip_path.name}", level="INFO")
        port_imgs = _extract_images_from_zip(
            port_zip_path, ctx.port_images, ctx, partitions=donor_list
        )
        _unpack_images_concurrently(
            port_imgs, ctx.port_images, ctx, allowed_names=set(donor_list)
        )

        # 3. Merge base vendor/odm/vendor_dlkm onto port_images
        merged_parts: list[str] = [
            p for p in donor_list if (ctx.port_images / p).is_dir()
        ]
        for base_part in BASE_KEEP_PARTITIONS:
            if _copy_partition_tree(base_part, ctx.base_images, ctx.port_images):
                if base_part not in merged_parts:
                    merged_parts.append(base_part)

        # 4. Optional second donor ROM overlay for config.port_parts
        if second_zip and Path(second_zip).is_file():
            second_zip_path = Path(second_zip)
            second_dir = ctx.build_dir / "secondrom" / "images"
            second_parts = list(ctx.config.port_parts)
            ctx.log(
                f"Extracting second donor ROM ({len(second_parts)} parts): {second_zip_path.name}",
                level="INFO",
            )
            second_imgs = _extract_images_from_zip(
                second_zip_path, second_dir, ctx, partitions=second_parts
            )
            _unpack_images_concurrently(
                second_imgs, second_dir, ctx, allowed_names=set(second_parts)
            )
            for part in second_parts:
                if _copy_partition_tree(part, second_dir, ctx.port_images):
                    if part not in merged_parts:
                        merged_parts.append(part)

        ctx.extra["merged_partitions"] = merged_parts

        # 5. Detect ROM metadata from build.prop files
        detect_rom_metadata(ctx)
        ctx.log(
            f"Metadata: base={ctx.base_device}/{ctx.base_product_device}, "
            f"port_sdk={ctx.port_android_sdk}, port_ver={ctx.port_android_version}, "
            f"region={ctx.regionmark}, 64bit_only={ctx.is_64bit_only}, "
            f"super_size={ctx.super_size}",
            level="INFO",
        )


STAGE = ExtractStage()
