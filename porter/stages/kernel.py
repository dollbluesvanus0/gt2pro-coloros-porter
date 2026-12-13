"""Stage: custom kernel integration, boot/vendor_boot repacking, and AVB vbmeta patching."""

from __future__ import annotations

import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import download_release_asset, verify_zip
from porter.tools.patch_vbmeta import patch_vbmeta

ANDROID_BOOT_MAGIC = b"ANDROID!"

PRIMARY_ANYKERNEL_PATTERN = r"AnyKernel3-RealmeGT2Pro-KSU-SUSFS.*\.zip"
FALLBACK_ANYKERNEL_PATTERN = r"AnyKernel3.*\.zip"


def is_android_boot_image(path: Path) -> bool:
    """Return True if ``path`` begins with the Android boot image magic header."""
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            return fh.read(len(ANDROID_BOOT_MAGIC)) == ANDROID_BOOT_MAGIC
    except OSError:
        return False


def is_anykernel_zip(path: Path) -> bool:
    """Return True if ``path`` is a valid ZIP archive containing ``anykernel.sh``."""
    if not path.is_file() or not zipfile.is_zipfile(path):
        return False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return any(
                Path(name).name == "anykernel.sh"
                for name in zf.namelist()
            )
    except zipfile.BadZipFile:
        return False


def _find_first_file(root: Path, pattern: str) -> Path | None:
    """Return the first regular file under ``root`` matching glob ``pattern`` (sorted)."""
    matches = sorted(p for p in root.rglob(pattern) if p.is_file())
    return matches[0] if matches else None


def _find_base_image(ctx: PortContext, filename: str) -> Path | None:
    """Locate a base ROM image such as ``boot.img`` or ``vendor_boot.img``."""
    direct = ctx.base_images / filename
    if direct.is_file():
        return direct
    baserom_root = ctx.build_dir / "baserom"
    if baserom_root.is_dir():
        return _find_first_file(baserom_root, filename)
    return None


def resolve_kernel_source(ctx: PortContext) -> Path | None:
    """Resolve the custom kernel artifact path (explicit path or GitHub Release download).

    Resolution order:
    1. Explicit ``ctx.config.custom_kernel`` path.
    2. GitHub release asset from ``ctx.config.susfs_module_repo`` at
       ``ctx.config.kernel_release_tag`` (unless set to ``"local"``), matching
       ``AnyKernel3-RealmeGT2Pro-KSU-SUSFS-*.zip`` with fallback to ``AnyKernel3*.zip``,
       downloaded into ``ctx.assets_dir / "preinstall"``.
    3. Local cached AnyKernel3 ZIP in ``devices/<product_device>`` or ``assets/preinstall``.
    """
    explicit = ctx.config.custom_kernel.strip()
    if explicit:
        explicit_path = Path(explicit).expanduser()
        if not explicit_path.is_file():
            raise FileNotFoundError(f"Custom kernel file not found: {explicit_path}")
        return explicit_path

    tag = ctx.config.kernel_release_tag.strip() or "latest"
    repo = ctx.config.susfs_module_repo.strip()
    preinstall_dir = ctx.assets_dir / "preinstall"

    if tag != "local" and repo:
        preinstall_dir.mkdir(parents=True, exist_ok=True)
        for pattern in (PRIMARY_ANYKERNEL_PATTERN, FALLBACK_ANYKERNEL_PATTERN):
            try:
                downloaded = download_release_asset(
                    repo,
                    pattern,
                    preinstall_dir,
                    tag=tag,
                    verify_zip_archive=True,
                )
                ctx.log(
                    f"Resolved kernel release asset ({repo}@{tag}): {downloaded.name}",
                    level="INFO",
                )
                return downloaded
            except LookupError:
                continue
            except Exception as exc:
                ctx.log(
                    f"Failed to download kernel from {repo}@{tag}: {exc}",
                    level="WARN",
                )
                break

    # Local fallback search
    search_dirs = [
        ctx.work_dir / "devices" / ctx.base_product_device,
        ctx.work_dir / "devices" / ctx.base_device,
        preinstall_dir,
    ]
    for search_dir in search_dirs:
        if not search_dir.is_dir():
            continue
        for candidate in sorted(search_dir.glob("AnyKernel3*.zip")):
            if is_anykernel_zip(candidate):
                ctx.log(f"Using local AnyKernel3 archive: {candidate}", level="INFO")
                return candidate

    return None


def _repack_boot_image(
    ctx: PortContext,
    boot_img: Path,
    kernel_file: Path,
    *,
    dtb_file: Path | None = None,
    out_boot: Path | None = None,
) -> Path:
    """Unpack ``boot_img`` via ``magiskboot``, replace kernel (and optional dtb), and repack."""
    magiskboot = ctx.resolve_tool("magiskboot")
    target = out_boot or boot_img
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="porter-boot-") as td:
        tmp = Path(td)
        work_boot = tmp / "boot.img"
        shutil.copy2(boot_img, work_boot)

        ctx.run_cmd([magiskboot, "unpack", "-h", "boot.img"], cwd=tmp, check=True)
        shutil.copy2(kernel_file, tmp / "kernel")

        if dtb_file is not None and dtb_file.is_file() and (tmp / "dtb").is_file():
            ctx.log(f"Replacing dtb in boot.img from {dtb_file.name}", level="INFO")
            shutil.copy2(dtb_file, tmp / "dtb")

        ctx.run_cmd([magiskboot, "repack", "boot.img", str(target)], cwd=tmp, check=True)

    return target


def _repack_vendor_boot_image(
    ctx: PortContext,
    vendor_boot_img: Path,
    dtb_file: Path,
    *,
    out_vendor_boot: Path | None = None,
) -> Path:
    """Unpack ``vendor_boot_img`` via ``magiskboot``, replace ``dtb``, and repack."""
    magiskboot = ctx.resolve_tool("magiskboot")
    target = out_vendor_boot or vendor_boot_img
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="porter-vboot-") as td:
        tmp = Path(td)
        work_vb = tmp / "vendor_boot.img"
        shutil.copy2(vendor_boot_img, work_vb)

        ctx.run_cmd([magiskboot, "unpack", "-h", "vendor_boot.img"], cwd=tmp, check=True)
        if (tmp / "dtb").is_file():
            ctx.log(f"Replacing dtb in vendor_boot.img from {dtb_file.name}", level="INFO")
            shutil.copy2(dtb_file, tmp / "dtb")

        ctx.run_cmd(
            [magiskboot, "repack", "vendor_boot.img", str(target)],
            cwd=tmp,
            check=True,
        )

    return target


def apply_custom_kernel(ctx: PortContext, kernel_source: Path) -> None:
    """Integrate an AnyKernel3 ZIP, prebuilt ``boot.img``, or raw ``Image`` into ``base_images``."""
    ctx.base_images.mkdir(parents=True, exist_ok=True)
    dest_boot = ctx.base_images / "boot.img"

    if is_anykernel_zip(kernel_source):
        ctx.log(f"Extracting AnyKernel3 archive: {kernel_source}", level="INFO")
        with tempfile.TemporaryDirectory(prefix="porter-anykernel-") as td:
            ak_dir = Path(td)
            with zipfile.ZipFile(kernel_source, "r") as zf:
                zf.extractall(ak_dir)

            kernel_file = _find_first_file(ak_dir, "Image*")
            if kernel_file is None:
                raise FileNotFoundError(
                    f"AnyKernel3 archive {kernel_source} does not contain an Image* kernel file"
                )
            dtb_file = _find_first_file(ak_dir, "dtb")
            dtbo_img = _find_first_file(ak_dir, "dtbo.img")

            if dtbo_img is not None:
                shutil.copy2(dtbo_img, ctx.base_images / "dtbo.img")
                ctx.log(f"Staged dtbo.img from AnyKernel3 archive", level="INFO")

            base_boot = _find_base_image(ctx, "boot.img")
            if base_boot is None:
                raise FileNotFoundError(
                    f"Base boot.img not found under {ctx.base_images} for kernel repacking"
                )

            _repack_boot_image(
                ctx,
                base_boot,
                kernel_file,
                dtb_file=dtb_file,
                out_boot=dest_boot,
            )

            # Only repack vendor_boot.img when a custom dtb is actually provided.
            if dtb_file is not None and dtb_file.is_file():
                base_vb = _find_base_image(ctx, "vendor_boot.img")
                if base_vb is not None:
                    _repack_vendor_boot_image(
                        ctx,
                        base_vb,
                        dtb_file,
                        out_vendor_boot=ctx.base_images / "vendor_boot.img",
                    )
            else:
                ctx.log(
                    "No dtb provided in AnyKernel3 archive; skipping vendor_boot.img repack",
                    level="INFO",
                )
        return

    if is_android_boot_image(kernel_source):
        ctx.log(f"Using prebuilt boot image: {kernel_source}", level="INFO")
        shutil.copy2(kernel_source, dest_boot)
        return

    # Raw kernel Image
    base_boot = _find_base_image(ctx, "boot.img")
    if base_boot is None:
        raise FileNotFoundError(
            f"Base boot.img not found under {ctx.base_images} for raw kernel repacking"
        )
    ctx.log(f"Repacking boot.img with raw kernel image: {kernel_source}", level="INFO")
    _repack_boot_image(ctx, base_boot, kernel_source, dtb_file=None, out_boot=dest_boot)
    ctx.log("No dtb provided with raw kernel image; skipping vendor_boot.img repack", level="INFO")


def _stage_partition_override(
    ctx: PortContext,
    label: str,
    preferred_name: str,
    explicit_path_str: str,
    dest_img: Path,
) -> bool:
    """Stage an optional custom partition image (raw ``.img`` or ``.zip`` containing ``.img``)."""
    raw = explicit_path_str.strip()
    if not raw:
        return False

    src = Path(raw).expanduser()
    if not src.is_file():
        raise FileNotFoundError(f"Custom {label} image not found: {src}")

    dest_img.parent.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(src):
        verify_zip(src)
        with tempfile.TemporaryDirectory(prefix=f"porter-{label}-") as td:
            tmp = Path(td)
            with zipfile.ZipFile(src, "r") as zf:
                zf.extractall(tmp)
            found = _find_first_file(tmp, preferred_name) or _find_first_file(tmp, "*.img")
            if found is None:
                raise FileNotFoundError(
                    f"No valid {preferred_name} or *.img found in custom {label} archive: {src}"
                )
            shutil.copy2(found, dest_img)
    else:
        shutil.copy2(src, dest_img)

    ctx.log(f"Staged custom {label} image -> {dest_img}", level="INFO")
    return True


def disable_avb_on_vbmeta(ctx: PortContext) -> list[Path]:
    """Disable AVB verity & verification on all ``vbmeta*.img`` files in base/port images."""
    seen: set[Path] = set()
    candidates: list[Path] = []
    for root in (ctx.base_images, ctx.port_images):
        if not root.is_dir():
            continue
        for img in sorted(root.glob("vbmeta*.img")):
            resolved = img.resolve()
            if img.is_file() and resolved not in seen:
                seen.add(resolved)
                candidates.append(img)

    patched: list[Path] = []
    for vbmeta_img in candidates:
        try:
            patch_vbmeta(vbmeta_img)
            ctx.log(f"Disabled AVB verification on {vbmeta_img.name}", level="INFO")
            patched.append(vbmeta_img)
        except ValueError as exc:
            # Fallback to vbmeta-disable-verification binary if available
            try:
                tool = ctx.resolve_tool("vbmeta-disable-verification")
            except FileNotFoundError:
                ctx.log(f"Skipping {vbmeta_img.name}: {exc}", level="WARN")
                continue
            res = ctx.run_cmd([tool, vbmeta_img], check=False, capture_output=True)
            if res.returncode == 0:
                ctx.log(
                    f"Disabled AVB verification on {vbmeta_img.name} via vbmeta-disable-verification",
                    level="INFO",
                )
                patched.append(vbmeta_img)
            else:
                ctx.log(
                    f"Skipping {vbmeta_img.name}: patch_vbmeta ({exc}) and tool failed",
                    level="WARN",
                )

    return patched


@dataclass(frozen=True)
class KernelStage:
    """Pipeline stage for custom kernel integration, partition overrides, and AVB disabling."""

    name: str = "kernel"
    description: str = "Integrate custom kernel/boot images and disable AVB on vbmeta images"

    def run(self, ctx: PortContext) -> None:
        kernel_source = resolve_kernel_source(ctx)
        if kernel_source is not None:
            apply_custom_kernel(ctx, kernel_source)
        else:
            ctx.log("No custom kernel configured or found; keeping stock boot.img", level="INFO")

        # Stage optional partition overrides (after kernel repack so explicit overrides win)
        _stage_partition_override(
            ctx,
            "recovery",
            "recovery.img",
            ctx.config.custom_recovery,
            ctx.base_images / "recovery.img",
        )
        _stage_partition_override(
            ctx,
            "dtbo",
            "dtbo.img",
            ctx.config.custom_dtbo,
            ctx.base_images / "dtbo.img",
        )
        _stage_partition_override(
            ctx,
            "vendor_boot",
            "vendor_boot.img",
            ctx.config.custom_vendor_boot,
            ctx.base_images / "vendor_boot.img",
        )

        # Disable AVB verification on all vbmeta*.img files
        disable_avb_on_vbmeta(ctx)


STAGE = KernelStage()
