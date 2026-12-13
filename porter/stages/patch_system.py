"""Stage: system-level patches, 64-bit conversion, props, overlays, tuning, and fstab."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.stages.extract import parse_build_prop
from porter.tools import systemui_color_overlay, webview_compat

_OMX_HAL_RE = re.compile(
    r"\s*<hal\b[^>]*>\s*<name>\s*android\.hardware\.media\.omx\s*</name>.*?</hal>\s*",
    re.DOTALL,
)

_DISABLED_LINE_RE = re.compile(r"^[ \t]*disabled(?:[ \t]|$)", re.MULTILINE)

_CUST_OVERLAY_PARTITIONS: tuple[str, ...] = (
    "my_product",
    "my_region",
    "my_stock",
    "my_carrier",
    "my_bigball",
    "my_heytap",
    "my_preload",
    "my_engineering",
)

_TUNING_SH = """\
#!/system/bin/sh
# ColorOS Port delayed post-boot runtime tuning (uclamp, dynamic I/O, VM/sched, display trace).
sleep 5

write_val() {
    [ -w "$1" ] && printf '%s\\n' "$2" > "$1" 2>/dev/null || true
}

# uclamp UI boost & background clamping
write_val /dev/cpuctl/top-app/cpu.uclamp.min 10
write_val /dev/cpuctl/top-app/cpu.uclamp.latency_sensitive 1
for grp in display systemui touch; do
    write_val "/dev/cpuctl/${grp}/cpu.uclamp.min" 15
    write_val "/dev/cpuctl/${grp}/cpu.uclamp.latency_sensitive" 1
done
write_val /dev/cpuctl/foreground/cpu.uclamp.min 5
write_val /dev/cpuctl/background/cpu.uclamp.max 40
write_val /dev/cpuctl/dex2oat/cpu.uclamp.max 50

# Dynamic block device I/O tuning (all dm-* and sd* queues)
for q in /sys/block/dm-*/queue /sys/block/sd*/queue; do
    [ -d "${q}" ] || continue
    write_val "${q}/read_ahead_kb" 128
    write_val "${q}/iostats" 0
done

# VM & scheduler sysctls
write_val /proc/sys/vm/swappiness 60
write_val /proc/sys/vm/page-cluster 0
write_val /proc/sys/vm/vfs_cache_pressure 80
write_val /proc/sys/vm/dirty_background_ratio 5
write_val /proc/sys/vm/dirty_ratio 15
write_val /proc/sys/vm/stat_interval 10
write_val /proc/sys/vm/compaction_proactiveness 0
write_val /proc/sys/vm/watermark_scale_factor 10
write_val /proc/sys/kernel/sched_schedstats 0
write_val /dev/memcg/apps/memory.swappiness 60
write_val /dev/memcg/system/memory.swappiness 50

# Disable Oplus SurfaceFlinger display tracing
[ -x /system/bin/setprop ] && /system/bin/setprop debug.sf.oplus_display_trace.enable 0 2>/dev/null || true
"""

_TUNING_RC = """\
# ColorOS Port runtime VM, uclamp, and device-mapper readahead tuning
service coloros_port_tuning /system/bin/sh /system_ext/bin/coloros_port_tuning.sh
    class late_start
    user root
    group root
    seclabel u:r:su:s0
    disabled
    oneshot

on property:sys.boot_completed=1
    write /dev/memcg/apps/memory.swappiness 60
    write /dev/memcg/system/memory.swappiness 50
    write /proc/sys/vm/swappiness 60
    write /proc/sys/vm/vfs_cache_pressure 80
    write /proc/sys/vm/page-cluster 0
    write /proc/sys/vm/dirty_background_ratio 5
    write /proc/sys/vm/dirty_ratio 15
    write /proc/sys/vm/stat_interval 10
    write /proc/sys/vm/compaction_proactiveness 0
    write /proc/sys/vm/watermark_scale_factor 10
    write /proc/sys/kernel/sched_schedstats 0
    write /dev/cpuctl/top-app/cpu.uclamp.min 10
    write /dev/cpuctl/top-app/cpu.uclamp.latency_sensitive 1
    write /dev/cpuctl/display/cpu.uclamp.min 15
    write /dev/cpuctl/display/cpu.uclamp.latency_sensitive 1
    write /dev/cpuctl/systemui/cpu.uclamp.min 15
    write /dev/cpuctl/systemui/cpu.uclamp.latency_sensitive 1
    write /dev/cpuctl/touch/cpu.uclamp.min 15
    write /dev/cpuctl/touch/cpu.uclamp.latency_sensitive 1
    write /dev/cpuctl/foreground/cpu.uclamp.min 5
    write /dev/cpuctl/background/cpu.uclamp.max 40
    write /dev/cpuctl/dex2oat/cpu.uclamp.max 50
    write /sys/block/dm-0/queue/read_ahead_kb 128
    write /sys/block/dm-1/queue/read_ahead_kb 128
    write /sys/block/dm-2/queue/read_ahead_kb 128
    write /sys/block/dm-3/queue/read_ahead_kb 128
    write /sys/block/dm-4/queue/read_ahead_kb 128
    write /sys/block/dm-5/queue/read_ahead_kb 128
    write /sys/block/dm-6/queue/read_ahead_kb 128
    write /sys/block/dm-7/queue/read_ahead_kb 128
    write /sys/block/dm-8/queue/read_ahead_kb 128
    write /sys/block/dm-9/queue/read_ahead_kb 128
    write /sys/block/dm-10/queue/read_ahead_kb 128
    write /sys/block/dm-11/queue/read_ahead_kb 128
    write /sys/block/dm-12/queue/read_ahead_kb 128
    write /sys/block/dm-13/queue/read_ahead_kb 128
    write /sys/block/dm-14/queue/read_ahead_kb 128
    write /sys/block/dm-15/queue/read_ahead_kb 128
    write /sys/block/dm-16/queue/read_ahead_kb 128
    write /sys/block/dm-17/queue/read_ahead_kb 128
    write /sys/block/dm-73/queue/read_ahead_kb 128
    setprop debug.sf.oplus_display_trace.enable 0
    start coloros_port_tuning
"""

_UI_DEXOPT_SH = """\
#!/system/bin/sh
# Compile core UI packages once after first boot when left in verify/run-from-apk/extract.
for pkg in \\
    com.android.systemui \\
    com.android.launcher \\
    com.android.settings \\
    com.oplus.battery \\
    com.coloros.gallery3d \\
    com.oplus.aod \\
    com.oplus.wallpapers \\
    com.google.android.inputmethod.latin; do
    /system/bin/pm path "${pkg}" >/dev/null 2>&1 || continue
    status="$(/system/bin/dumpsys package "${pkg}" 2>/dev/null | grep -m1 'status=' || true)"
    case "${status}" in
        *status=run-from-apk*|*status=verify*|*status=extract*)
            /system/bin/cmd package compile -m speed-profile -f "${pkg}" >/dev/null 2>&1 || true
            after="$(/system/bin/dumpsys package "${pkg}" 2>/dev/null | grep -m1 'status=' || true)"
            case "${after}" in
                *status=run-from-apk*|*status=verify*|*status=extract*)
                    /system/bin/cmd package compile -m speed -f "${pkg}" >/dev/null 2>&1 || true
                    ;;
            esac
            ;;
    esac
done
"""

_UI_DEXOPT_RC = """\
service coloros_port_ui_dexopt /system/bin/sh /system_ext/bin/coloros_port_ui_dexopt.sh
    class late_start
    user root
    group root
    seclabel u:r:su:s0
    disabled
    oneshot

on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true
    start coloros_port_ui_dexopt
"""

_POST_BOOT_IO_SNIPPET = """\
    # coloros_port_io_tuning
    for sdq in /sys/block/sd*/queue; do
        [ -d "$sdq" ] || continue
        echo 128 > "$sdq/read_ahead_kb" 2>/dev/null
        echo none > "$sdq/scheduler" 2>/dev/null || echo mq-deadline > "$sdq/scheduler" 2>/dev/null
        echo 0 > "$sdq/iostats" 2>/dev/null
    done
    [ -w /proc/sys/vm/watermark_scale_factor ] && echo 10 > /proc/sys/vm/watermark_scale_factor 2>/dev/null
"""


def _is_elf32(path: Path) -> bool:
    """Return True when ``path`` is a 32-bit ELF binary (EI_CLASS == 1)."""
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            hdr = fh.read(5)
        return len(hdr) >= 5 and hdr[:4] == b"\x7fELF" and hdr[4] == 1
    except OSError:
        return False


def _set_prop_in_file(prop_file: Path, updates: dict[str, str], *, only_existing: bool = False) -> bool:
    """Update or append ``key=value`` entries in a single ``.prop`` file."""
    if not prop_file.is_file():
        if only_existing:
            return False
        prop_file.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
    else:
        lines = prop_file.read_text(encoding="utf-8", errors="ignore").splitlines()

    seen: set[str] = set()
    changed = False
    new_lines: list[str] = []

    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            key = line.split("=", 1)[0]
            if key in updates:
                seen.add(key)
                replacement = f"{key}={updates[key]}"
                if line != replacement:
                    changed = True
                new_lines.append(replacement)
                continue
        new_lines.append(line)

    if not only_existing:
        for key, value in updates.items():
            if key not in seen:
                new_lines.append(f"{key}={value}")
                changed = True

    if changed or not prop_file.is_file():
        prop_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
        return True
    return False


def convert_64bit_only(ctx: PortContext) -> bool:
    """Convert vendor/odm props and disable 32-bit OMX/ssgqmigd when donor is 64-bit-only."""
    images = ctx.port_images
    has_app32 = (images / "system" / "system" / "bin" / "app_process32").is_file()
    has_zygote64_32 = (
        images / "system" / "system" / "etc" / "init" / "hw" / "init.zygote64_32.rc"
    ).is_file()

    if has_app32 and has_zygote64_32 and not ctx.is_64bit_only:
        return False

    ctx.is_64bit_only = True
    ctx.log("64-bit-only donor detected; converting vendor/odm props and disabling 32-bit OMX", level="INFO")

    abi_updates = {
        "ro.vendor.product.cpu.abilist": "arm64-v8a",
        "ro.vendor.product.cpu.abilist32": "",
        "ro.odm.product.cpu.abilist": "arm64-v8a",
        "ro.odm.product.cpu.abilist32": "",
        "ro.zygote": "zygote64",
    }
    for part in ("vendor", "odm"):
        part_dir = images / part
        if not part_dir.is_dir():
            continue
        for prop_file in part_dir.rglob("*.prop"):
            if prop_file.is_file() and not prop_file.is_symlink():
                _set_prop_in_file(prop_file, abi_updates, only_existing=True)

    vendor_build_prop = images / "vendor" / "build.prop"
    vendor_default_prop = images / "vendor" / "default.prop"
    if vendor_build_prop.is_file():
        vb_text = vendor_build_prop.read_text(encoding="utf-8", errors="ignore")
        vd_text = (
            vendor_default_prop.read_text(encoding="utf-8", errors="ignore")
            if vendor_default_prop.is_file()
            else ""
        )
        if not re.search(r"^ro\.zygote=zygote64$", vb_text, re.MULTILINE) and not re.search(
            r"^ro\.zygote=zygote64$", vd_text, re.MULTILINE
        ):
            _set_prop_in_file(vendor_build_prop, {"ro.zygote": "zygote64"}, only_existing=False)

    # Disable 32-bit media.omx service in vendor/odm init .rc and VINTF manifests
    for part in ("vendor", "odm"):
        omx_bin = images / part / "bin" / "hw" / "android.hardware.media.omx@1.0-service"
        if not _is_elf32(omx_bin):
            continue
        ctx.log(f"Detected 32-bit media.omx in {part}; disabling OMX in init and VINTF", level="INFO")

        init_dir = images / part / "etc" / "init"
        if init_dir.is_dir():
            for rc_file in init_dir.rglob("*.rc"):
                if rc_file.is_symlink() or not rc_file.is_file():
                    continue
                rc_text = rc_file.read_text(encoding="utf-8", errors="ignore")
                if "android.hardware.media.omx" in rc_text or rc_file.name == "android.hardware.media.omx@1.0-service.rc":
                    if not _DISABLED_LINE_RE.search(rc_text):
                        if rc_text and not rc_text.endswith("\n"):
                            rc_text += "\n"
                        rc_file.write_text(rc_text + "    disabled\n", encoding="utf-8", newline="\n")

        vintf_dir = images / part / "etc" / "vintf"
        if vintf_dir.is_dir():
            for xml_path in vintf_dir.rglob("*.xml"):
                if xml_path.is_symlink() or not xml_path.is_file():
                    continue
                text = xml_path.read_text(encoding="utf-8", errors="ignore")
                if "<manifest" not in text or "android.hardware.media.omx" not in text:
                    continue
                updated, count = _OMX_HAL_RE.subn("\n", text)
                if count:
                    xml_path.write_text(updated, encoding="utf-8", newline="\n")

    # Disable 32-bit ssgqmigd if present
    ssgqmigd_bin = images / "vendor" / "bin" / "ssgqmigd"
    vendor_init_dir = images / "vendor" / "etc" / "init"
    if _is_elf32(ssgqmigd_bin) and vendor_init_dir.is_dir():
        for rc_file in vendor_init_dir.rglob("*.rc"):
            if rc_file.is_symlink() or not rc_file.is_file():
                continue
            rc_text = rc_file.read_text(encoding="utf-8", errors="ignore")
            if "ssgqmigd" in rc_text and not _DISABLED_LINE_RE.search(rc_text):
                if rc_text and not rc_text.endswith("\n"):
                    rc_text += "\n"
                rc_file.write_text(rc_text + "    disabled\n", encoding="utf-8", newline="\n")

    return True


def relocate_cust_overlays(ctx: PortContext) -> int:
    """Relocate ``cust/*/overlay`` APKs to top-level ``<part>/overlay/`` and remove ``cust/*/overlay``."""
    images = ctx.port_images
    pipeline_region = ""
    for prop_rel in (
        "my_region/build.prop",
        "my_manifest/build.prop",
        "my_product/build.prop",
    ):
        pf = images / prop_rel
        if pf.is_file():
            for line in pf.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("ro.oplus.pipeline.region="):
                    pipeline_region = line.split("=", 1)[1].strip()
                    break
        if pipeline_region:
            break

    regions: list[str] = []
    if ctx.regionmark:
        regions.append(ctx.regionmark)
    if pipeline_region and pipeline_region not in regions:
        regions.append(pipeline_region)

    cleaned = 0
    for part in _CUST_OVERLAY_PARTITIONS:
        cust_dir = images / part / "cust"
        if not cust_dir.is_dir():
            continue

        target_overlay = images / part / "overlay"
        copied_any = False

        for reg in regions:
            src_overlay = cust_dir / reg / "overlay"
            if not src_overlay.is_dir():
                continue
            target_overlay.mkdir(parents=True, exist_ok=True)
            for entry in sorted(src_overlay.iterdir()):
                dst = target_overlay / entry.name
                if not dst.exists():
                    if entry.is_dir():
                        shutil.copytree(entry, dst, symlinks=True)
                    else:
                        shutil.copy2(entry, dst)
                    copied_any = True

        # Fallback: if no active region directory existed, copy from any cust/*/overlay
        if not copied_any:
            for src_overlay in sorted(cust_dir.glob("*/overlay")):
                if not src_overlay.is_dir():
                    continue
                target_overlay.mkdir(parents=True, exist_ok=True)
                for entry in sorted(src_overlay.iterdir()):
                    dst = target_overlay / entry.name
                    if not dst.exists():
                        if entry.is_dir():
                            shutil.copytree(entry, dst, symlinks=True)
                        else:
                            shutil.copy2(entry, dst)

        for cust_overlay_dir in sorted(cust_dir.glob("*/overlay")):
            if cust_overlay_dir.is_dir():
                shutil.rmtree(cust_overlay_dir)
                cleaned += 1

    if cleaned:
        ctx.log(
            f"Relocated and cleaned {cleaned} cust/*/overlay directory(ies) to prevent Zygote fd allowlist crash",
            level="INFO",
        )
    return cleaned


def install_compat_xmls_and_policy(ctx: PortContext) -> None:
    """Copy Android 17 VINTF compat XMLs, Bruce feature XMLs, and ``property_compat.json``."""
    images = ctx.port_images
    data = ctx.data_dir

    # 1. Android 17 compat VINTF XMLs
    omapi_src = data / "android17_compat" / "odm" / "etc" / "vintf" / "manifest" / "secure_element_omapi_service.xml"
    if omapi_src.is_file() and (images / "odm").is_dir():
        omapi_dst = images / "odm" / "etc" / "vintf" / "manifest" / "secure_element_omapi_service.xml"
        omapi_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(omapi_src, omapi_dst)
        os.chmod(omapi_dst, 0o644)

    fcm5_src = data / "android17_compat" / "system" / "etc" / "vintf" / "compatibility_matrix.5.xml"
    vintf_sys_dir = images / "system" / "system" / "etc" / "vintf"
    if fcm5_src.is_file() and vintf_sys_dir.is_dir():
        fcm5_dst = vintf_sys_dir / "compatibility_matrix.5.xml"
        if not fcm5_dst.is_file():
            shutil.copy2(fcm5_src, fcm5_dst)
            os.chmod(fcm5_dst, 0o644)

    # 2. Bruce feature XMLs
    bruce_dir = data / "bruce"
    if bruce_dir.is_dir() and (images / "my_product").is_dir():
        ext_dir = images / "my_product" / "etc" / "extension"
        ext_dir.mkdir(parents=True, exist_ok=True)
        for xml_src in sorted(bruce_dir.glob("*-bruce.xml")):
            xml_dst = ext_dir / xml_src.name
            shutil.copy2(xml_src, xml_dst)
            os.chmod(xml_dst, 0o644)

    # 3. property_compat.json
    prop_compat_src = data / "property_compat.json"
    if prop_compat_src.is_file() and (images / "system_ext").is_dir():
        json.loads(prop_compat_src.read_text(encoding="utf-8"))
        prop_compat_dst = images / "system_ext" / "etc" / "oplus" / "property_compat.json"
        prop_compat_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prop_compat_src, prop_compat_dst)
        os.chmod(prop_compat_dst, 0o644)
        ctx.register_fs_entry(
            "system_ext",
            "etc/oplus/property_compat.json",
            "u:object_r:system_file:s0",
            uid=0,
            gid=0,
            mode="0644",
        )


def _run_prop_tool_batch_dir(
    ctx: PortContext,
    prop_name: str,
    updates: dict[str, str],
) -> bool:
    """Attempt ``coloros-tools prop-tool batch-dir``; return False if unavailable."""
    try:
        binary = ctx.resolve_tool("coloros-tools")
    except FileNotFoundError:
        return False

    stdin_payload = "".join(f"set-existing {k}={v}\n" for k, v in updates.items())
    res = subprocess.run(
        [
            str(binary),
            "prop-tool",
            "batch-dir",
            "--dir",
            str(ctx.port_images),
            "--name",
            prop_name,
            "--stdin",
        ],
        input=stdin_payload,
        text=True,
        capture_output=True,
        check=False,
    )
    return res.returncode == 0


def apply_perf_and_compat_props(ctx: PortContext) -> None:
    """Apply GT 2 Pro / ART / SurfaceFlinger / logd_lite properties across ROM props."""
    images = ctx.port_images
    if not images.is_dir():
        return

    logd_size = (ctx.config.logd_size or "256K").strip() or "256K"

    perf_props: dict[str, str] = {
        "dalvik.vm.dex2oat-threads": "6",
        "dalvik.vm.boot-dex2oat-threads": "8",
        "dalvik.vm.background-dex2oat-threads": "4",
        "dalvik.vm.usap_pool_enabled": "true",
        "debug.sf.oplus_display_trace.enable": "0",
        "debug.sf.predict_hwc_composition_strategy": "1",
        "ro.surface_flinger.use_content_detection_for_refresh_rate": "true",
        "ro.surface_flinger.game_default_frame_rate_override": "120",
        "debug.oplus.systrace_enhance": "false",
    }

    logd_props: dict[str, str] = {
        "ro.logd.size": logd_size,
        "ro.logd.size.stats": logd_size,
        "persist.logd.log.load.on": "0",
        "ro.logd.log.load.on": "0",
        "persist.logd.flowctrl.on": "0",
        "ro.logd.flowctrl.on": "0",
    }

    all_existing_updates = dict(perf_props)
    if ctx.config.logd_lite:
        all_existing_updates.update(logd_props)

    for prop_name in ("build.prop", "default.prop"):
        if not _run_prop_tool_batch_dir(ctx, prop_name, all_existing_updates):
            for prop_file in images.rglob(prop_name):
                if prop_file.is_file() and not prop_file.is_symlink():
                    _set_prop_in_file(prop_file, all_existing_updates, only_existing=True)

    # Ensure core ART/SF props are present in my_product/build.prop
    my_prod_prop = images / "my_product" / "build.prop"
    if my_prod_prop.is_file():
        _set_prop_in_file(
            my_prod_prop,
            {
                "dalvik.vm.dex2oat-threads": "6",
                "dalvik.vm.boot-dex2oat-threads": "8",
                "dalvik.vm.background-dex2oat-threads": "4",
                "debug.sf.oplus_display_trace.enable": "0",
                "debug.sf.predict_hwc_composition_strategy": "1",
                "ro.surface_flinger.use_content_detection_for_refresh_rate": "true",
                "ro.surface_flinger.game_default_frame_rate_override": "120",
            },
            only_existing=False,
        )

    # Ensure USAP pool enabled in system/system/build.prop when present
    sys_prop = images / "system" / "system" / "build.prop"
    if sys_prop.is_file():
        _set_prop_in_file(sys_prop, {"dalvik.vm.usap_pool_enabled": "true"}, only_existing=True)

    # Ensure logd_lite props in my_product/etc/bruce/build.prop (or my_product/build.prop)
    if ctx.config.logd_lite:
        bruce_dir = images / "my_product" / "etc" / "bruce"
        bruce_prop = bruce_dir / "build.prop"
        if bruce_dir.is_dir() or bruce_prop.is_file():
            _set_prop_in_file(bruce_prop, logd_props, only_existing=False)
        elif my_prod_prop.is_file():
            _set_prop_in_file(my_prod_prop, logd_props, only_existing=False)


def run_webview_and_systemui_overlays(ctx: PortContext) -> None:
    """Run ``webview_compat`` and ``systemui_color_overlay`` when framework & tools exist."""
    images = ctx.port_images
    framework = images / "system" / "system" / "framework" / "framework-res.apk"
    if not framework.is_file():
        framework = images / "system" / "framework" / "framework-res.apk"
    if not framework.is_file():
        return

    try:
        aapt2 = ctx.resolve_tool("aapt2")
    except FileNotFoundError:
        ctx.log("aapt2 not found; skipping WebView and SystemUI overlay generation", level="WARN")
        return

    # 1. WebView compat overlay
    try:
        apksigner = ctx.resolve_tool("apksigner")
        keys_dir = ctx.bin_dir / "key"
        if not keys_dir.is_dir():
            keys_dir = ctx.work_dir / "otatools" / "key"
        if (keys_dir / "testkey.pk8").is_file():
            staged = webview_compat.stage_overlay(images, aapt2, apksigner, keys=keys_dir)
            if staged:
                ctx.register_fs_entry(
                    "system_ext",
                    "overlay/ColorOSWebViewCompat.apk",
                    "u:object_r:vendor_overlay_file:s0",
                    uid=0,
                    gid=0,
                    mode="0644",
                )
                ctx.log("Staged ColorOSWebViewCompat.apk overlay", level="INFO")
    except Exception as exc:
        ctx.log(f"WebView compat overlay skipped/failed: {exc}", level="WARN")

    # 2. SystemUI color overlay
    systemui = next(images.rglob("SystemUI.apk"), None)
    if systemui is not None and systemui.is_file():
        try:
            fixes = systemui_color_overlay.find_fixes(
                systemui_color_overlay.aapt_dump(aapt2, "resources", systemui),
                systemui_color_overlay.aapt_dump(aapt2, "resources", framework),
            )
            overlay_config = images / "system_ext" / "overlay" / "config" / "config.xml"
            if fixes:
                with tempfile.TemporaryDirectory(prefix="sysui-colors-") as tmp:
                    tmp_dir = Path(tmp)
                    systemui_color_overlay.write_sources(fixes, tmp_dir)
                    systemui_color_overlay.update_overlay_config(overlay_config, True)
                    ctx.log(
                        f"SystemUI color compatibility: generated {len(fixes)} fix(es)",
                        level="INFO",
                    )
            elif overlay_config.is_file():
                systemui_color_overlay.update_overlay_config(overlay_config, False)
        except Exception as exc:
            ctx.log(f"SystemUI color overlay skipped/failed: {exc}", level="WARN")


def _patch_vendor_post_boot_ra_kb(images: Path) -> int:
    """Patch ``ra_kb=(256|512|1024)`` -> ``ra_kb=128`` in ``vendor/bin/init.kernel.post_boot-*.sh``."""
    vendor_bin = images / "vendor" / "bin"
    if not vendor_bin.is_dir():
        return 0

    patched_count = 0
    fn_start_re = re.compile(
        r"^(?:function\s+configure_read_ahead_kb_values|configure_read_ahead_kb_values\(\))"
    )
    ra_kb_re = re.compile(r"ra_kb=(?:256|512|1024)\b")

    for script in sorted(vendor_bin.glob("init.kernel.post_boot-*.sh")):
        if not script.is_file() or script.is_symlink():
            continue
        text = script.read_text(encoding="utf-8", errors="ignore")
        if "configure_read_ahead_kb_values" not in text:
            continue
        if "# coloros_port_io_tuning" in text:
            continue

        out_lines: list[str] = []
        in_fn = False
        for line in text.splitlines(keepends=True):
            if fn_start_re.match(line):
                in_fn = True
            if in_fn:
                line = ra_kb_re.sub("ra_kb=128", line)
            if in_fn and line.startswith("}"):
                out_lines.append(_POST_BOOT_IO_SNIPPET)
                in_fn = False
            out_lines.append(line)

        script.write_text("".join(out_lines), encoding="utf-8", newline="")
        patched_count += 1

    return patched_count


def stage_post_boot_tuning(ctx: PortContext) -> None:
    """Stage ``coloros_port_tuning.{sh,rc}`` and patch vendor post-boot ``ra_kb``."""
    images = ctx.port_images
    if (images / "system_ext" / "etc").is_dir():
        sh_rel = "bin/coloros_port_tuning.sh"
        rc_rel = "etc/init/coloros_port_tuning.rc"
        sh_file = images / "system_ext" / sh_rel
        rc_file = images / "system_ext" / rc_rel

        sh_file.parent.mkdir(parents=True, exist_ok=True)
        rc_file.parent.mkdir(parents=True, exist_ok=True)
        sh_file.write_text(_TUNING_SH, encoding="utf-8", newline="\n")
        os.chmod(sh_file, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        rc_file.write_text(_TUNING_RC, encoding="utf-8", newline="\n")
        os.chmod(rc_file, 0o644)

        ctx.register_fs_entry(
            "system_ext", sh_rel, "u:object_r:system_file:s0", uid=0, gid=2000, mode="0755"
        )
        ctx.register_fs_entry(
            "system_ext", rc_rel, "u:object_r:system_file:s0", uid=0, gid=0, mode="0644"
        )

    patched = _patch_vendor_post_boot_ra_kb(images)
    if patched:
        ctx.log(f"Patched ra_kb=128 in {patched} vendor post-boot script(s)", level="INFO")


def stage_ui_boot_dexopt(ctx: PortContext) -> None:
    """Stage or remove ``coloros_port_ui_dexopt.{sh,rc}`` under ``system_ext``."""
    images = ctx.port_images
    sh_rel = "bin/coloros_port_ui_dexopt.sh"
    rc_rel = "etc/init/coloros_port_ui_dexopt.rc"
    sh_file = images / "system_ext" / sh_rel
    rc_file = images / "system_ext" / rc_rel

    if not ctx.config.ui_boot_dexopt:
        sh_file.unlink(missing_ok=True)
        rc_file.unlink(missing_ok=True)
        return

    if not (images / "system_ext" / "etc").is_dir():
        return

    sh_file.parent.mkdir(parents=True, exist_ok=True)
    rc_file.parent.mkdir(parents=True, exist_ok=True)
    sh_file.write_text(_UI_DEXOPT_SH, encoding="utf-8", newline="\n")
    os.chmod(sh_file, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    rc_file.write_text(_UI_DEXOPT_RC, encoding="utf-8", newline="\n")
    os.chmod(rc_file, 0o644)

    ctx.register_fs_entry(
        "system_ext", sh_rel, "u:object_r:system_file:s0", uid=0, gid=2000, mode="0755"
    )
    ctx.register_fs_entry(
        "system_ext", rc_rel, "u:object_r:system_file:s0", uid=0, gid=0, mode="0644"
    )


def _strip_fstab_encryption_python(fstab_path: Path) -> bool:
    """Pure-Python fallback removing fileencryption / metadata_encryption flags from fstab."""
    original = fstab_path.read_text(encoding="utf-8", errors="ignore")
    updated = original
    for pattern in (
        r",fileencryption=[^,\s]+",
        r",metadata_encryption=[^,\s]+",
        r",forceencrypt=[^,\s]+",
        r",forcefdeorfbe=[^,\s]+",
        r",inlinecrypt",
        r",wrappedkey",
    ):
        updated = re.sub(pattern, "", updated)
    updated = updated.replace("fileencryption", "encryptable")
    if updated != original:
        fstab_path.write_text(updated, encoding="utf-8", newline="\n")
        return True
    return False


def disable_data_encryption_if_needed(ctx: PortContext) -> int:
    """Disable userdata encryption in ``fstab.*`` on non-CN builds or when configured."""
    should_remove = bool(ctx.config.remove_data_encryption)
    region = (ctx.regionmark or "").strip()
    if not should_remove and region and region.upper() != "CN":
        should_remove = True
        ctx.log(
            f"Non-CN ROM ({region}) detected; automatically removing data encryption",
            level="INFO",
        )
    if not should_remove:
        return 0

    try:
        rust_bin: Path | None = ctx.resolve_tool("coloros-tools")
    except FileNotFoundError:
        rust_bin = None

    count = 0
    for fstab in sorted(ctx.port_images.rglob("fstab.*")):
        if not fstab.is_file() or fstab.is_symlink():
            continue
        used_rust = False
        if rust_bin is not None:
            res = ctx.run_cmd(
                [rust_bin, "prop-tool", "clean-fstab", "--fstab", str(fstab), "--remove-encryption"],
                check=False,
                capture_output=True,
                quiet=True,
            )
            if res.returncode == 0:
                used_rust = True
                count += 1
        if not used_rust:
            if _strip_fstab_encryption_python(fstab):
                count += 1

    if count:
        ctx.log(f"Removed data encryption from {count} fstab file(s)", level="INFO")
    return count


_DONOR_HW_PROPS_TO_COMMENT: tuple[str, ...] = (
    "ro.vendor.mtk",
    "ro.oplus.mtk",
    "ro.oplus.resolution",
    "ro.oplus.display.wm_size_resolution_switch.support",
    "ro.density.screenzoom",
    "ro.oplus.density.qhd_default",
    "ro.oplus.density.fhd_default",
    "ro.oplus.key.actionbutton",
    "ro.oplus.audio.support.foldingmode",
    "ro.config.fold_disp",
    "persist.oplus.display.fold.support",
    "ro.oplus.haptic",
    "persist.sys.oplus.wlan.atpc.qcom_use_iw",
    "ro.product.oplus.cpuinfo",
    "ro.product.oplus.device",
    "persist.oplus.software.audio.right_volume_key",
    "persist.oplus.software.alertslider.location",
)

_LEGACY_DISPLAY_PROPS_TO_COMMENT: tuple[str, ...] = (
    "ro.lcd.display.screen",
    "ro.display.brightness",
    "ro.oplus.lcd.display",
)

_MY_PRODUCT_FORCE_KEYS: tuple[str, ...] = (
    "ro.build.version.oplusrom",
    "ro.build.version.oplusrom.display",
    "ro.build.version.oplusrom.confidential",
    "ro.build.version.realmeui",
)

_PRESERVED_DONOR_PERM_PATTERNS: tuple[str, ...] = (
    "multimedia*.xml",
    "*permissions*.xml",
    "*google*.xml",
    "*configs*.xml",
    "*gsm*.xml",
    "feature_activity_preload.xml",
    "*gemini*.xml",
    "*gms*.xml",
    "*camera*.xml",
)

_VENDOR_OVERLAY_RELABEL_NAMES: tuple[str, ...] = (
    "FrameworksResTarget_Vendor",
    "SecureElementResTarget_Vendor",
    "WifiResMainlineTarget",
    "WifiResMainlineTarget_spf",
    "WifiResTarget",
    "WifiResTarget_spf",
)


def _parse_android_major(value: str | int | None) -> int | None:
    if value is None:
        return None
    m = re.match(r"^\s*(\d+)", str(value))
    return int(m.group(1)) if m else None


def _sdk_to_android_major(sdk: int) -> int | None:
    if sdk <= 0:
        return None
    if sdk >= 37:
        return 17
    if sdk == 36:
        return 16
    if sdk == 35:
        return 15
    return 14


def _infer_base_android_major(ctx: PortContext) -> int | None:
    ver = _parse_android_major(ctx.base_android_version)
    return ver if ver is not None else _sdk_to_android_major(ctx.base_android_sdk)


def _infer_port_android_major(ctx: PortContext) -> int | None:
    ver = _parse_android_major(ctx.port_android_version)
    return ver if ver is not None else _sdk_to_android_major(ctx.port_android_sdk)


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def _copy_tree_merge(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)


def _comment_out_props(prop_files: Sequence[Path], keys: Sequence[str]) -> int:
    if not keys:
        return 0
    patterns = [re.compile(rf"^{re.escape(k)}(?:[=_.].*)?$") for k in keys]
    changed_files = 0
    for pf in prop_files:
        if not pf.is_file() or pf.is_symlink():
            continue
        lines = pf.read_text(encoding="utf-8", errors="ignore").splitlines()
        out_lines: list[str] = []
        changed = False
        for line in lines:
            stripped = line.lstrip()
            if stripped and not stripped.startswith("#") and any(p.match(stripped) for p in patterns):
                out_lines.append(f"#{line}")
                changed = True
            else:
                out_lines.append(line)
        if changed:
            pf.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
            changed_files += 1
    return changed_files


def _delete_prop_keys(prop_file: Path, keys: Sequence[str]) -> bool:
    if not prop_file.is_file() or not keys:
        return False
    key_set = set(keys)
    lines = prop_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    new_lines: list[str] = []
    changed = False
    for line in lines:
        if "=" in line and not line.lstrip().startswith("#"):
            k = line.split("=", 1)[0].strip()
            if k in key_set:
                changed = True
                continue
        new_lines.append(line)
    if changed:
        prop_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
    return changed


def _replace_substrings_in_prop_files(prop_dir: Path, pairs: Sequence[tuple[str, str]]) -> int:
    active = [
        (src, dst)
        for src, dst in pairs
        if src and dst and src != dst and src.lower() != "ossi" and dst.lower() != "ossi"
    ]
    if not active or not prop_dir.is_dir():
        return 0
    changed_files = 0
    for prop_file in sorted(prop_dir.rglob("build.prop")):
        if not prop_file.is_file() or prop_file.is_symlink():
            continue
        text = prop_file.read_text(encoding="utf-8", errors="ignore")
        updated = text
        for src, dst in active:
            updated = updated.replace(src, dst)
        if updated != text:
            prop_file.write_text(updated, encoding="utf-8", newline="\n")
            changed_files += 1
    return changed_files


def _append_lines_idempotent(path: Path, lines: Sequence[str]) -> bool:
    if not path.is_file():
        return False
    existing_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    existing_set = {ln.strip() for ln in existing_lines}
    to_add = [ln for ln in lines if ln.strip() not in existing_set]
    if not to_add:
        return False
    new_lines = existing_lines + to_add
    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
    return True


def backfill_vndk_apex(ctx: PortContext) -> bool:
    """Copy missing ``com.android.vndk.v<ver>.apex`` from ``base_images`` when needed by vendor."""
    vendor_dir = ctx.port_images / "vendor"
    if not vendor_dir.is_dir():
        return False

    vndk_version = ""
    for prop_file in sorted(vendor_dir.rglob("*.prop")):
        if not prop_file.is_file() or prop_file.is_symlink():
            continue
        val = parse_build_prop(prop_file).get("ro.vndk.version", "").strip()
        if val:
            vndk_version = val
            break
    if not vndk_version:
        return False

    apex_name = f"com.android.vndk.v{vndk_version}.apex"
    dst = ctx.port_images / "system_ext" / "apex" / apex_name
    if dst.is_file():
        return False

    src = ctx.base_images / "system_ext" / "apex" / apex_name
    if not src.is_file():
        ctx.log(f"Missing {apex_name} in both port and base system_ext/apex", level="WARN")
        return False

    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, 0o644)
    ctx.register_fs_entry(
        "system_ext", f"apex/{apex_name}", "u:object_r:system_file:s0", uid=0, gid=0, mode="0644"
    )
    ctx.log(f"Copied missing VNDK APEX from baserom: {apex_name}", level="INFO")
    return True


def backfill_mediaserver_lib(ctx: PortContext) -> int:
    """Copy ``liboplusbindermonitor.so`` from ``base_images`` to matching paths in ``port_images``."""
    if not ctx.base_images.is_dir():
        return 0
    copied = 0
    for src in sorted(ctx.base_images.rglob("liboplusbindermonitor.so")):
        if not src.is_file() or src.is_symlink():
            continue
        rel = src.relative_to(ctx.base_images)
        dst = ctx.port_images / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        if len(rel.parts) >= 2 and (ctx.port_images / rel.parts[0]).is_dir():
            part = rel.parts[0]
            rel_in_part = Path(*rel.parts[1:]).as_posix()
            ctx_label = "u:object_r:vendor_file:s0" if part in {"vendor", "odm"} else "u:object_r:system_lib_file:s0"
            ctx.register_fs_entry(part, rel_in_part, ctx_label, uid=0, gid=0, mode="0644")
        copied += 1
    if copied:
        ctx.log(f"Backfilled liboplusbindermonitor.so ({copied} file(s))", level="INFO")
    return copied


def remove_a17_incompatible_files(ctx: PortContext) -> None:
    """Remove obsolete verity/recovery artifacts and Android 17 incompatible vendor soterservice."""
    images = ctx.port_images
    if _infer_port_android_major(ctx) == 17:
        soter = images / "vendor" / "app" / "soterservice"
        if soter.exists():
            shutil.rmtree(soter, ignore_errors=True)
            ctx.log("Removed vendor/app/soterservice for Android 17 compatibility", level="INFO")

    prod_etc = images / "product" / "etc"
    if prod_etc.is_dir():
        for entry in sorted(prod_etc.glob("auto-install*")):
            _remove_path(entry)

    for part in ("system", "vendor", "product"):
        _remove_path(images / part / "verity_key")
        _remove_path(images / part / "recovery-from-boot.p")


def _merge_my_product_props_python(
    base_prop: Path,
    donor_bak: Path,
    target_prop: Path,
    bruce_prop: Path,
) -> None:
    base_text = base_prop.read_text(encoding="utf-8", errors="ignore").rstrip("\n")
    import_line = "import /mnt/vendor/my_product/etc/bruce/build.prop"
    if import_line not in base_text.splitlines():
        target_text = f"{base_text}\n\n{import_line}\n" if base_text else f"{import_line}\n"
    else:
        target_text = f"{base_text}\n"
    target_prop.write_text(target_text, encoding="utf-8", newline="\n")

    base_map = parse_build_prop(base_prop)
    force_set = set(_MY_PRODUCT_FORCE_KEYS)
    additions: dict[str, str] = {}
    donor_force_vals: dict[str, str] = {}

    for raw in donor_bak.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k in force_set:
            if v:
                donor_force_vals[k] = v
            continue
        if k not in base_map:
            additions[k] = v

    for k in _MY_PRODUCT_FORCE_KEYS:
        if k in donor_force_vals:
            additions[k] = donor_force_vals[k]

    bruce_prop.parent.mkdir(parents=True, exist_ok=True)
    bruce_lines = ["# Properties added by the port"] + [f"{k}={v}" for k, v in additions.items()]
    bruce_prop.write_text("\n".join(bruce_lines) + "\n", encoding="utf-8", newline="\n")


def _merge_my_product_props(ctx: PortContext, base_prop: Path, port_prop: Path, bruce_prop: Path) -> None:
    stripped_lines = [
        line
        for line in port_prop.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not line.lstrip().startswith("ro.oplus.audio.")
    ]
    bruce_prop.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".prop", delete=False, encoding="utf-8", newline="\n") as tmp_fh:
        tmp_fh.write("\n".join(stripped_lines) + "\n")
        donor_bak = Path(tmp_fh.name)

    try:
        shutil.copy2(base_prop, port_prop)
        _append_lines_idempotent(port_prop, ("import /mnt/vendor/my_product/etc/bruce/build.prop",))
        used_rust = False
        try:
            rust_bin = ctx.resolve_tool("coloros-tools")
        except FileNotFoundError:
            rust_bin = None
        if rust_bin is not None:
            res = ctx.run_cmd(
                [
                    rust_bin,
                    "prop-tool",
                    "merge",
                    "--base",
                    str(base_prop),
                    "--port",
                    str(donor_bak),
                    "--output",
                    str(port_prop),
                    "--bruce-output",
                    str(bruce_prop),
                    "--import-bruce",
                ],
                check=False,
                capture_output=True,
                quiet=True,
            )
            used_rust = res.returncode == 0
        if not used_rust:
            _merge_my_product_props_python(base_prop, donor_bak, port_prop, bruce_prop)
    finally:
        donor_bak.unlink(missing_ok=True)


def _sync_manifest_props(
    ctx: PortContext,
    base_manifest_props: dict[str, str],
    port_manifest_prop: Path,
    port_manifest_props: dict[str, str],
    base_ver: int | None,
) -> None:
    if not port_manifest_prop.is_file():
        return

    base_dev_code = base_manifest_props.get("ro.oplus.version.my_manifest", "").split("_")[0].strip()
    port_dev_code = port_manifest_props.get("ro.oplus.version.my_manifest", "").split("_")[0].strip()
    _delete_prop_keys(
        port_manifest_prop,
        ("ro.build.version.release", "ro.oplus.watermark.betaversiononly.enable"),
    )

    updates: dict[str, str] = {}
    if base_manifest_props.get("ro.product.first_api_level"):
        updates["ro.product.first_api_level"] = base_manifest_props["ro.product.first_api_level"]
    for key in (
        "ro.vendor.oplus.market.name",
        "ro.vendor.oplus.market.enname",
        "ro.product.ab_ota_partitions",
    ):
        val = base_manifest_props.get(key, "").strip()
        if val:
            updates[key] = val

    if base_dev_code and port_dev_code and port_dev_code != base_dev_code:
        for dkey in ("ro.build.display.id", "ro.build.display.id.show"):
            cur = port_manifest_props.get(dkey, "").strip()
            if cur:
                updates[dkey] = cur.replace(port_dev_code, base_dev_code)

    if base_ver is not None and base_ver <= 14 and base_manifest_props:
        suffix_tokens = (".name", ".model", ".manufacturer", ".device", ".brand", ".my_product.type")
        for k, v in base_manifest_props.items():
            if any(tok in k for tok in suffix_tokens):
                if k == "ro.product.vendor.brand":
                    updates[k] = "OPPO"
                elif k in port_manifest_props:
                    updates[k] = v

    if updates:
        _set_prop_in_file(port_manifest_prop, updates, only_existing=False)


def _sync_my_product_hardware_assets(ctx: PortContext, base_my_product_type: str) -> None:
    images = ctx.port_images
    base_mp = ctx.base_images / "my_product"
    port_mp = images / "my_product"
    if not (base_mp.is_dir() and port_mp.is_dir()):
        return

    _copy_tree_merge(base_mp / "vendor", port_mp / "vendor")

    if (base_mp / "res").is_dir():
        shutil.rmtree(port_mp / "res", ignore_errors=True)
        _copy_tree_merge(base_mp / "res", port_mp / "res")

    base_app = base_mp / "app"
    if base_app.is_dir():
        vulkan = base_app / "com.oplus.vulkanLayer"
        if vulkan.is_dir():
            _copy_tree_merge(vulkan, port_mp / "app" / "com.oplus.vulkanLayer")
        for gpudir in sorted(base_app.glob("com.oplus.gpudrivers.*")):
            if gpudir.is_dir():
                _copy_tree_merge(gpudir, port_mp / "app" / gpudir.name)

    base_perm = base_mp / "etc" / "permissions"
    port_perm = port_mp / "etc" / "permissions"
    if base_perm.is_dir():
        preserved: list[tuple[str, bytes]] = []
        if port_perm.is_dir():
            for xml_file in sorted(port_perm.glob("*.xml")):
                if any(fnmatch.fnmatch(xml_file.name, pat) for pat in _PRESERVED_DONOR_PERM_PATTERNS):
                    preserved.append((xml_file.name, xml_file.read_bytes()))
        port_perm.mkdir(parents=True, exist_ok=True)
        for src_xml in sorted(base_perm.glob("*.xml")):
            if src_xml.is_file():
                shutil.copy2(src_xml, port_perm / src_xml.name)
        for name, data in preserved:
            (port_perm / name).write_bytes(data)

    base_ext = base_mp / "etc" / "extension"
    port_ext = port_mp / "etc" / "extension"
    if base_ext.is_dir():
        port_ext.mkdir(parents=True, exist_ok=True)
        for src_xml in sorted(base_ext.glob("*.xml")):
            if src_xml.is_file():
                shutil.copy2(src_xml, port_ext / src_xml.name)

    for cfg_name in ("sys_game_manager_config.json", "sys_graphic_enhancement_config.json"):
        src_cfg = base_ext / cfg_name
        dst_cfg = port_ext / cfg_name
        if src_cfg.is_file():
            dst_cfg.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_cfg, dst_cfg)
        else:
            dst_cfg.unlink(missing_ok=True)

    base_etc = base_mp / "etc"
    port_etc = port_mp / "etc"
    if base_etc.is_dir():
        port_etc.mkdir(parents=True, exist_ok=True)
        for pattern in ("refresh_rate_config.xml", "sys_resolution_switch_config.xml", "default_volume_tables.xml", "audio*.xml", "Multimedia_*.xml"):
            for src_file in sorted(base_etc.glob(pattern)):
                if src_file.is_file():
                    shutil.copy2(src_file, port_etc / src_file.name)
        for sub_name in ("vibrator", "fusionlight_profile"):
            src_sub = base_etc / sub_name
            if src_sub.is_dir():
                dst_sub = port_etc / sub_name
                shutil.rmtree(dst_sub, ignore_errors=True)
                _copy_tree_merge(src_sub, dst_sub)
        if (base_etc / "breenospeech2").is_dir():
            _copy_tree_merge(base_etc / "breenospeech2", port_etc / "breenospeech2")

    port_ov = port_mp / "overlay"
    if port_ov.is_dir():
        for apk in sorted(port_ov.glob("*display*.apk")):
            if any(ch.isdigit() for ch in apk.name):
                apk.unlink(missing_ok=True)
    if base_my_product_type:
        for ov_apk in sorted(ctx.base_images.rglob(f"*{base_my_product_type}*.apk")):
            if ov_apk.is_file():
                port_ov.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ov_apk, port_ov / ov_apk.name)

    base_carrier = next(ctx.base_images.rglob("CarrierConfigOverlay*.apk"), None)
    if base_carrier is not None and base_carrier.is_file():
        port_carrier = next(images.rglob("CarrierConfigOverlay*.apk"), None)
        if port_carrier is not None and port_carrier.is_file():
            shutil.copy2(base_carrier, port_carrier)
        else:
            port_ov.mkdir(parents=True, exist_ok=True)
            shutil.copy2(base_carrier, port_ov / base_carrier.name)


def merge_base_my_product_and_manifest(ctx: PortContext) -> None:
    """Merge hardware props/assets from ``base_images`` ``my_product`` & ``my_manifest``."""
    images = ctx.port_images
    base_ver = _infer_base_android_major(ctx)
    port_ver = _infer_port_android_major(ctx)

    base_manifest_props = parse_build_prop(ctx.base_images / "my_manifest" / "build.prop")
    port_manifest_prop = images / "my_manifest" / "build.prop"
    port_manifest_props = parse_build_prop(port_manifest_prop)

    base_mp_prop = ctx.base_images / "my_product" / "build.prop"
    port_mp_prop = images / "my_product" / "build.prop"
    bruce_prop = images / "my_product" / "etc" / "bruce" / "build.prop"
    base_mp_props = parse_build_prop(base_mp_prop)
    port_mp_props = parse_build_prop(port_mp_prop)

    base_dev_code = base_manifest_props.get("ro.oplus.version.my_manifest", "").split("_")[0].strip()
    port_dev_code = port_manifest_props.get("ro.oplus.version.my_manifest", "").split("_")[0].strip()
    base_my_product_type = base_mp_props.get("ro.oplus.image.my_product.type", "").strip()
    port_my_product_type = port_mp_props.get("ro.oplus.image.my_product.type", "").strip()

    _sync_manifest_props(ctx, base_manifest_props, port_manifest_prop, port_manifest_props, base_ver)

    sec_patch = port_manifest_props.get("ro.build.version.security_patch", "").strip()
    if sec_patch:
        for prop_file in images.rglob("build.prop"):
            if prop_file.is_file() and not prop_file.is_symlink():
                _set_prop_in_file(prop_file, {"ro.build.version.security_patch": sec_patch}, only_existing=True)

    if base_mp_prop.is_file() and port_mp_prop.is_file():
        _merge_my_product_props(ctx, base_mp_prop, port_mp_prop, bruce_prop)
        ctx.log("Merged base my_product/build.prop with donor bruce/build.prop", level="INFO")

    _replace_substrings_in_prop_files(
        images,
        (
            (port_dev_code, base_dev_code),
            (port_manifest_props.get("ro.product.model", "").strip(), base_manifest_props.get("ro.product.model", "").strip() or ctx.base_product_device),
            (port_manifest_props.get("ro.product.name", "").strip(), base_manifest_props.get("ro.product.name", "").strip()),
            (port_my_product_type, base_my_product_type),
            (port_manifest_props.get("ro.product.device", "").strip(), base_manifest_props.get("ro.product.device", "").strip() or ctx.base_device),
        ),
    )

    comment_keys = list(_DONOR_HW_PROPS_TO_COMMENT)
    if base_ver is not None and port_ver is not None and base_ver < 15 and port_ver > 15:
        comment_keys.extend(_LEGACY_DISPLAY_PROPS_TO_COMMENT)
    _comment_out_props((port_mp_prop, bruce_prop), comment_keys)

    if bruce_prop.is_file():
        mkt_updates = {
            k: base_manifest_props[k].strip()
            for k in ("ro.vendor.oplus.market.name", "ro.vendor.oplus.market.enname")
            if base_manifest_props.get(k, "").strip()
        }
        if mkt_updates:
            _set_prop_in_file(bruce_prop, mkt_updates, only_existing=True)

    density = base_mp_props.get("ro.sf.lcd_density", "").strip()
    if not density and (ctx.base_images / "my_product").is_dir():
        for pf in sorted((ctx.base_images / "my_product").rglob("*.prop")):
            if pf.is_file() and not pf.is_symlink():
                density = parse_build_prop(pf).get("ro.sf.lcd_density", "").strip()
                if density:
                    break
    if not density:
        density = "480"
    if port_mp_prop.is_file():
        _set_prop_in_file(port_mp_prop, {"ro.sf.lcd_density": density}, only_existing=False)

    sys_prop = images / "system" / "system" / "build.prop"
    if sys_prop.is_file():
        _set_prop_in_file(sys_prop, {"persist.sys.disable_rescue": "true"}, only_existing=False)

    _sync_my_product_hardware_assets(ctx, base_my_product_type)

    if port_ver in {16, 17} and base_ver is not None and base_ver < 15:
        aiboost_src = images / "odm" / "lib64" / "libaiboost.so"
        if aiboost_src.is_file() and (images / "my_product").is_dir():
            aiboost_dst = images / "my_product" / "lib64" / "libaiboost.so"
            aiboost_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(aiboost_src, aiboost_dst)


def ensure_android_ext_shared_library(ctx: PortContext) -> bool:
    """Ensure ``GoogleExtShared.apk`` is present in ``my_bigball/non_overlay/app/GoogleExtShared``."""
    images = ctx.port_images
    if not (images / "my_bigball").is_dir():
        return False

    rel_apk = "non_overlay/app/GoogleExtShared/GoogleExtShared.apk"
    target = images / "my_bigball" / rel_apk
    if not target.is_file():
        port_candidate = images / "my_product" / rel_apk
        base_candidate = ctx.base_images / "my_product" / rel_apk
        if port_candidate.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(port_candidate), str(target))
        elif base_candidate.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(base_candidate, target)
        else:
            return False

    ctx.register_fs_entry(
        "my_bigball", "non_overlay/app/GoogleExtShared", "u:object_r:system_file:s0", uid=0, gid=0, mode="0755"
    )
    ctx.register_fs_entry(
        "my_bigball", rel_apk, "u:object_r:system_file:s0", uid=0, gid=0, mode="0644"
    )
    return True


def _patch_vendor_file_contexts_a17(contexts_file: Path) -> bool:
    if not contexts_file.is_file():
        return False
    lines = contexts_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    prefixes = tuple(f"/vendor/overlay/{name}" for name in _VENDOR_OVERLAY_RELABEL_NAMES)
    new_lines: list[str] = []
    changed = False
    for line in lines:
        if any(line.startswith(p) for p in prefixes):
            updated = re.sub(
                r"u:object_r:vendor_file:s0\s*$",
                "u:object_r:vendor_overlay_file:s0",
                line,
            )
            if updated != line:
                changed = True
            new_lines.append(updated)
        else:
            new_lines.append(line)

    if not any("/vendor/overlay(/.*)?" in ln for ln in new_lines):
        new_lines.append("/vendor/overlay(/.*)? u:object_r:vendor_overlay_file:s0")
        changed = True
    if not any(re.match(r"^/dev/ion\s", ln) for ln in new_lines):
        new_lines.append("/dev/ion u:object_r:ion_device:s0")
        changed = True

    if changed:
        contexts_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
    return changed


def patch_legacy_vendor_sepolicy_and_contexts(ctx: PortContext) -> None:
    """Apply Android 16/17 SELinux CIL rules, A17 vendor_file_contexts relabels, and ASCII cleanup."""
    images = ctx.port_images
    base_ver = _infer_base_android_major(ctx)
    port_ver = _infer_port_android_major(ctx)

    if port_ver in {16, 17} and (base_ver is None or base_ver < port_ver):
        plat_cil = images / "system" / "system" / "etc" / "selinux" / "plat_sepolicy.cil"
        vendor_dir = images / "vendor" / "etc" / "selinux"
        system_ext_dir = images / "system_ext" / "etc" / "selinux"
        vendor_cil = vendor_dir / "vendor_sepolicy.cil"
        system_ext_cil = system_ext_dir / "system_ext_sepolicy.cil"

        if plat_cil.is_file() and vendor_cil.is_file():
            plat_text = plat_cil.read_text(encoding="utf-8", errors="ignore")
            vendor_text = vendor_cil.read_text(encoding="utf-8", errors="ignore")
            sys_ext_text = system_ext_cil.read_text(encoding="utf-8", errors="ignore") if system_ext_cil.is_file() else ""
            search_blobs = (vendor_text, sys_ext_text, plat_text)

            def has_type(type_name: str) -> bool:
                pat = re.compile(rf"^\(type {re.escape(type_name)}\)$", re.MULTILINE)
                return any(bool(pat.search(blob)) for blob in search_blobs if blob)

            def append_cil(stem: Path, rules: Sequence[str]) -> bool:
                did_change = False
                for suffix in (".cil", "_debug.cil"):
                    target = Path(f"{stem}{suffix}")
                    if _append_lines_idempotent(target, rules):
                        did_change = True
                return did_change

            have_nlmsg = bool(
                re.search(
                    r"^\(class netlink_route_socket \([^)]*[ \t]nlmsg[ \t]*\)\)$",
                    plat_text,
                    re.MULTILINE,
                )
            )
            added = False
            if have_nlmsg and has_type("vendor_netmgrd"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    (
                        "(allow vendor_netmgrd self (netlink_route_socket (nlmsg)))",
                        "(allowx vendor_netmgrd self (nlmsg netlink_route_socket ((range 0x10 0x7a))))",
                    ),
                )
            if have_nlmsg and has_type("oplus_dump_netcfg") and system_ext_cil.is_file():
                added |= append_cil(
                    system_ext_dir / "system_ext_sepolicy",
                    (
                        "(allow oplus_dump_netcfg self (netlink_route_socket (nlmsg)))",
                        "(allowx oplus_dump_netcfg self (nlmsg netlink_route_socket ((range 0x10 0x1d) (range 0x1f 0x7a))))",
                    ),
                )
            if has_type("hal_cryptoeng_oplus") and re.search(r"^\(class qipcrtr_socket[ \t]", plat_text, re.MULTILINE):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    (
                        "(allow hal_cryptoeng_oplus self (qipcrtr_socket (create read write getattr setattr lock append bind connect getopt setopt shutdown)))",
                    ),
                )
            if has_type("hal_urcc_default") and has_type("vendor_latency_device"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    ("(allow hal_urcc_default vendor_latency_device (chr_file (open read write getattr ioctl)))",),
                )
            if has_type("criticallog") and has_type("hal_project_oplus_aidl"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    ("(allow criticallog hal_project_oplus_aidl (binder (call)))",),
                )
            if has_type("occe_create") and has_type("servicemanager"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    ("(allow occe_create servicemanager (binder (call)))",),
                )
            if has_type("rild") and has_type("system_app"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    ("(allow rild system_app (binder (call)))",),
                )
            if has_type("hal_oplus_rpmh_aidl_default") and has_type("vndbinder_device"):
                added |= append_cil(
                    vendor_dir / "vendor_sepolicy",
                    ("(allow hal_oplus_rpmh_aidl_default vndbinder_device (chr_file (ioctl read write getattr lock append map open)))",),
                )
            if added:
                ctx.log("Applied Android 16/17 legacy vendor SELinux CIL rules", level="INFO")

    if port_ver == 17:
        for fc_path in (
            images / "config" / "vendor_file_contexts",
            images / "vendor" / "etc" / "selinux" / "vendor_file_contexts",
        ):
            _patch_vendor_file_contexts_a17(fc_path)

    cfg_dir = images / "config"
    if cfg_dir.is_dir():
        for fc_file in sorted(cfg_dir.glob("*_file_contexts")):
            if not fc_file.is_file():
                continue
            raw_lines = fc_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            ascii_lines = [ln for ln in raw_lines if ln.isascii()]
            if len(ascii_lines) != len(raw_lines):
                fc_file.write_text("\n".join(ascii_lines) + "\n", encoding="utf-8", newline="\n")


def patch_legacy_init_and_seccomp(ctx: PortContext) -> None:
    """Patch legacy init services, seccomp policies (qspm/atfwd), and ueventd bridge."""
    images = ctx.port_images
    base_ver = _infer_base_android_major(ctx)
    port_ver = _infer_port_android_major(ctx)

    if port_ver in {16, 17} and (base_ver is None or base_ver < port_ver):
        # 1. Comment out exec_start dump_storaged_appio in init.rc
        init_rc = images / "system" / "system" / "etc" / "init" / "hw" / "init.rc"
        if init_rc.is_file():
            lines = init_rc.read_text(encoding="utf-8", errors="ignore").splitlines()
            out_lines: list[str] = []
            changed = False
            for line in lines:
                if re.match(r"^[ \t]*exec_start[ \t]+dump_storaged_appio(?:[ \t]|$)", line):
                    indent = line[: len(line) - len(line.lstrip(" \t"))]
                    out_lines.append(f"{indent}# Disabled for enforcing port builds: {line.lstrip()}")
                    changed = True
                else:
                    out_lines.append(line)
            if changed:
                init_rc.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")

        # 2. Guard set_timezone() in a2lrootfs.sh
        a2l_sh = images / "system" / "system" / "bin" / "a2lrootfs.sh"
        guard_marker = "# Guard: skip container timezone setup when a2lrootfs is absent"
        if a2l_sh.is_file():
            text = a2l_sh.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"^[ \t]*set_timezone[ \t]*\(\)", text, re.MULTILINE) and guard_marker not in text:
                guard_lines = [
                    f"    {guard_marker}",
                    '    if [ ! -f "$rootfs/usrimg" ] && [ ! -d "$rootfs/usr/share/zoneinfo" ]; then',
                    "        return 0",
                    "    fi",
                ]
                src_lines = text.splitlines()
                patched_lines: list[str] = []
                inserted = False
                i = 0
                while i < len(src_lines):
                    ln = src_lines[i]
                    patched_lines.append(ln)
                    if not inserted:
                        m = re.match(r"^\s*set_timezone\s*\(\)\s*(\{)?\s*$", ln)
                        if m:
                            if m.group(1):
                                patched_lines.extend(guard_lines)
                                inserted = True
                            else:
                                j = i + 1
                                while j < len(src_lines):
                                    patched_lines.append(src_lines[j])
                                    if src_lines[j].strip().startswith("{"):
                                        patched_lines.extend(guard_lines)
                                        inserted = True
                                        i = j
                                        break
                                    j += 1
                    i += 1
                if inserted:
                    a2l_sh.write_text("\n".join(patched_lines) + "\n", encoding="utf-8", newline="\n")

        # 3. Disable vendor.qvirtmgr when vendor.qti.qvirt VINTF backend is absent
        init_target_rc = images / "vendor" / "etc" / "init" / "hw" / "init.target.rc"
        if init_target_rc.is_file():
            vintf_dir = images / "vendor" / "etc" / "vintf"
            has_qvirt = vintf_dir.is_dir() and any(
                "vendor.qti.qvirt" in p.read_text(encoding="utf-8", errors="ignore")
                for p in vintf_dir.rglob("*.xml")
                if p.is_file()
            )
            if not has_qvirt:
                lines = init_target_rc.read_text(encoding="utf-8", errors="ignore").splitlines()
                out_lines = []
                changed = False
                for line in lines:
                    if re.match(r"^[ \t]*(?:enable|start)[ \t]+vendor\.qvirtmgr(?:[ \t]|$)", line):
                        indent = line[: len(line) - len(line.lstrip(" \t"))]
                        out_lines.append(f"{indent}# Disabled: vendor lacks vendor.qti.qvirt backend: {line.lstrip()}")
                        changed = True
                    else:
                        out_lines.append(line)
                if changed:
                    init_target_rc.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")

    # 4. Patch atfwd@2.0.policy
    vendor_dir = images / "vendor"
    if vendor_dir.is_dir():
        for policy_file in sorted(vendor_dir.rglob("atfwd@2.0.policy")):
            _append_lines_idempotent(policy_file, ("getid: 1", "gettid: 1", "setpriority: 1"))

    # 5. Android 17 qspm seccomp, vendor ueventd bridge, and NFC debug defaults
    if port_ver == 17:
        qspm_policy = images / "vendor" / "etc" / "seccomp_policy" / "qspm.policy"
        if qspm_policy.is_file():
            q_lines = qspm_policy.read_text(encoding="utf-8", errors="ignore").splitlines()
            if "renameat2: 1" not in {ln.strip() for ln in q_lines}:
                new_q: list[str] = []
                inserted = False
                for ln in q_lines:
                    new_q.append(ln)
                    if not inserted and ln.strip() == "renameat: 1":
                        new_q.append("renameat2: 1")
                        inserted = True
                if not inserted:
                    new_q.append("renameat2: 1")
                qspm_policy.write_text("\n".join(new_q) + "\n", encoding="utf-8", newline="\n")

        legacy_ueventd = images / "vendor" / "ueventd.rc"
        target_ueventd = images / "vendor" / "etc" / "ueventd.rc"
        if legacy_ueventd.is_file():
            needs_bridge = not target_ueventd.is_file() or (
                "import /vendor/ueventd.rc" not in target_ueventd.read_text(encoding="utf-8", errors="ignore")
                and target_ueventd.stat().st_size <= 1024
            )
            if needs_bridge:
                target_ueventd.parent.mkdir(parents=True, exist_ok=True)
                target_ueventd.write_text(
                    "# Android 17 reads vendor uevent rules from /vendor/etc/ueventd.rc.\n"
                    "import /vendor/ueventd.rc\n",
                    encoding="utf-8",
                    newline="\n",
                )
                os.chmod(target_ueventd, 0o644)
                ctx.register_fs_entry(
                    "vendor", "etc/ueventd.rc", "u:object_r:vendor_configs_file:s0", uid=0, gid=0, mode="0644"
                )

        mp_prop = images / "my_product" / "build.prop"
        if mp_prop.is_file():
            _set_prop_in_file(
                mp_prop,
                {
                    "persist.nfc.smartcard.recorder.enable": "false",
                    "persist.nfc.vendor_debug_enabled": "false",
                    "persist.nfc.snoop_log_mode": "filtered",
                },
                only_existing=False,
            )


@dataclass(frozen=True)
class PatchSystemStage:
    """Apply system-level compatibility, props, overlays, tuning, and fstab patches."""

    name: str = "patch_system"
    description: str = "Apply 64-bit conversion, VNDK/manifest/my_product merges, compat XMLs, props, SELinux/init fixes, and fstab patches"

    def run(self, ctx: PortContext) -> None:
        convert_64bit_only(ctx)
        backfill_vndk_apex(ctx)
        backfill_mediaserver_lib(ctx)
        remove_a17_incompatible_files(ctx)
        merge_base_my_product_and_manifest(ctx)
        ensure_android_ext_shared_library(ctx)
        relocate_cust_overlays(ctx)
        install_compat_xmls_and_policy(ctx)
        apply_perf_and_compat_props(ctx)
        run_webview_and_systemui_overlays(ctx)
        stage_post_boot_tuning(ctx)
        stage_ui_boot_dexopt(ctx)
        patch_legacy_vendor_sepolicy_and_contexts(ctx)
        patch_legacy_init_and_seccomp(ctx)
        disable_data_encryption_if_needed(ctx)


STAGE = PatchSystemStage()
