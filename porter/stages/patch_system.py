"""Stage: system-level patches, 64-bit conversion, props, overlays, tuning, and fstab."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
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


@dataclass(frozen=True)
class PatchSystemStage:
    """Apply system-level compatibility, props, overlays, tuning, and fstab patches."""

    name: str = "patch_system"
    description: str = "Apply 64-bit conversion, compat XMLs, props, overlays, tuning, and fstab patches"

    def run(self, ctx: PortContext) -> None:
        convert_64bit_only(ctx)
        relocate_cust_overlays(ctx)
        install_compat_xmls_and_policy(ctx)
        apply_perf_and_compat_props(ctx)
        run_webview_and_systemui_overlays(ctx)
        stage_post_boot_tuning(ctx)
        stage_ui_boot_dexopt(ctx)
        disable_data_encryption_if_needed(ctx)


STAGE = PatchSystemStage()
