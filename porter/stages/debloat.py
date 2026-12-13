"""Stage: debloat donor partitions and stage preinstalled applications."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import (
    download_file,
    download_release_asset,
    verify_sha256,
    verify_zip,
)
from porter.tools import debloat as debloat_tool

_PHONESKY_PRIVAPP_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<permissions>
    <privapp-permissions package="com.android.vending">
        <permission name="android.permission.ALLOCATE_AGGRESSIVE"/>
        <permission name="android.permission.BACKUP"/>
        <permission name="android.permission.BATTERY_STATS"/>
        <permission name="android.permission.CHANGE_COMPONENT_ENABLED_STATE"/>
        <permission name="android.permission.CHANGE_DEVICE_IDLE_TEMP_WHITELIST"/>
        <permission name="android.permission.CHANGE_OVERLAY_PACKAGES"/>
        <permission name="android.permission.CLEAR_APP_CACHE"/>
        <permission name="android.permission.CONNECTIVITY_INTERNAL"/>
        <permission name="android.permission.DELETE_PACKAGES"/>
        <permission name="android.permission.DUMP"/>
        <permission name="android.permission.FORCE_STOP_PACKAGES"/>
        <permission name="android.permission.GET_ACCOUNTS_PRIVILEGED"/>
        <permission name="android.permission.GET_APP_OPS_STATS"/>
        <permission name="android.permission.INSTALL_PACKAGES"/>
        <permission name="android.permission.INTERACT_ACROSS_USERS"/>
        <permission name="android.permission.LOADER_USAGE_STATS"/>
        <permission name="android.permission.MANAGE_ROLLBACKS"/>
        <permission name="android.permission.MANAGE_USERS"/>
        <permission name="android.permission.PACKAGE_USAGE_STATS"/>
        <permission name="android.permission.PACKAGE_VERIFICATION_AGENT"/>
        <permission name="android.permission.READ_PRIVILEGED_PHONE_STATE"/>
        <permission name="android.permission.READ_RUNTIME_PROFILES"/>
        <permission name="android.permission.REAL_GET_TASKS"/>
        <permission name="android.permission.REBOOT"/>
        <permission name="android.permission.SEND_DEVICE_CUSTOMIZATION_READY"/>
        <permission name="android.permission.SEND_SAFETY_CENTER_UPDATE"/>
        <permission name="android.permission.SET_PREFERRED_APPLICATIONS"/>
        <permission name="android.permission.START_ACTIVITIES_FROM_BACKGROUND"/>
        <permission name="android.permission.STATUS_BAR"/>
        <permission name="android.permission.SUBSTITUTE_NOTIFICATION_APP_NAME"/>
        <permission name="android.permission.UPDATE_DEVICE_STATS"/>
        <permission name="android.permission.WRITE_SECURE_SETTINGS"/>
        <permission name="com.android.permission.USE_INSTALLER_V2"/>
    </privapp-permissions>
</permissions>
"""

_GMS_DEFAULT_PERMS_XML = """\
<?xml version="1.0" encoding="utf-8"?>
<exceptions>
    <exception package="com.google.android.gms">
        <permission name="android.permission.BLUETOOTH_CONNECT" fixed="false"/>
        <permission name="android.permission.BLUETOOTH_SCAN" fixed="false"/>
        <permission name="android.permission.BLUETOOTH_ADVERTISE" fixed="false"/>
    </exception>
</exceptions>
"""

_KSU_INSTALL_SH = """\
#!/system/bin/sh
# Install KernelSU Manager once as a user app under /data/app/<pkg>-*/base.apk
# so KernelSU throne_tracker authenticates it while keeping /product/app clean
# and allowing the user to hide or uninstall it afterwards.
KSU_APK="/system_ext/etc/ksu_preset/KernelSU.apk"
MARKER="/data/local/tmp/.coloros_port_ksu_installed"
[ -f "${KSU_APK}" ] || exit 0
[ "$(/system/bin/getprop persist.sys.coloros_port.ksu_installed 2>/dev/null)" = "1" ] && exit 0
[ -f "${MARKER}" ] && exit 0

case "$(/system/bin/pm path me.weishu.kernelsu 2>/dev/null)" in
    *:/data/app/*)
        /system/bin/setprop persist.sys.coloros_port.ksu_installed 1 >/dev/null 2>&1 || true
        touch "${MARKER}" 2>/dev/null || true
        exit 0
        ;;
esac

for _attempt in 1 2 3; do
    if /system/bin/pm install -r -d "${KSU_APK}" >/dev/null 2>&1; then
        /system/bin/setprop persist.sys.coloros_port.ksu_installed 1 >/dev/null 2>&1 || true
        touch "${MARKER}" 2>/dev/null || true
        exit 0
    fi
    sleep 3
done
"""

_KSU_INSTALL_RC = """\
service coloros_port_ksu_install /system/bin/sh /system_ext/bin/coloros_port_ksu_install.sh
    class late_start
    user root
    group root
    seclabel u:r:su:s0
    disabled
    oneshot

on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true
    start coloros_port_ksu_install
"""


def _is_valid_apk(path: Path, min_bytes: int = 1024) -> bool:
    """Return True when ``path`` is a readable APK zip containing AndroidManifest.xml."""
    if not path.is_file() or path.stat().st_size < min_bytes:
        return False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            if "AndroidManifest.xml" not in zf.namelist():
                return False
            return zf.testzip() is None
    except (zipfile.BadZipFile, OSError):
        return False


def _is_valid_ime_apk(path: Path, aapt2: Path | None = None) -> bool:
    """Validate that an IME APK is a valid APK and declares InputMethod if aapt2 is available."""
    if not _is_valid_apk(path, min_bytes=5_000_000):
        return False
    if aapt2 is not None and aapt2.is_file():
        res = subprocess.run(
            [str(aapt2), "dump", "xmltree", str(path), "--file", "AndroidManifest.xml"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            return "android.view.InputMethod" in res.stdout
    return True


def _find_local_apk(candidates: list[Path], min_bytes: int = 1024) -> Path | None:
    """Return the first existing valid APK among candidate files or directories."""
    for candidate in candidates:
        if candidate.is_file() and _is_valid_apk(candidate, min_bytes=min_bytes):
            return candidate
        if candidate.is_dir():
            for apk in sorted(candidate.glob("*.apk")):
                if _is_valid_apk(apk, min_bytes=min_bytes):
                    return apk
    return None


def _download_via_apkmirror(
    ctx: PortContext,
    app_key: str,
    dest: Path,
    min_bytes: int,
) -> bool:
    """Invoke ``porter.tools.download_apkmirror`` to fetch an APK."""
    script = Path(__file__).resolve().parents[1] / "tools" / "download_apkmirror.py"
    if not script.is_file():
        return False
    target_sdk = str(ctx.port_android_sdk or 35)
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = ctx.run_cmd(
        [
            sys.executable,
            str(script),
            "--app",
            app_key,
            "--output",
            str(dest),
            "--min-bytes",
            str(min_bytes),
            "--target-sdk",
            target_sdk,
        ],
        check=False,
    )
    return res.returncode == 0 and _is_valid_apk(dest, min_bytes=min_bytes)


def _download_from_mirrors(
    ctx: PortContext,
    dest: Path,
    urls: list[str],
    min_bytes: int,
) -> bool:
    """Try downloading a valid APK from a sequence of fallback mirror URLs."""
    curl_bin = shutil.which("curl")
    ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
    for url in urls:
        if not url:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if curl_bin:
            res = subprocess.run(
                [
                    curl_bin,
                    "-fsSL",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    "60",
                    "--retry",
                    "2",
                    "--retry-delay",
                    "2",
                    "-A",
                    ua,
                    "-o",
                    str(dest),
                    "--",
                    url,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if res.returncode == 0 and _is_valid_apk(dest, min_bytes=min_bytes):
                return True
            dest.unlink(missing_ok=True)
        try:
            download_file(url, dest, verify_zip_archive=True, force=True, timeout=60)
            if _is_valid_apk(dest, min_bytes=min_bytes):
                return True
        except Exception as exc:
            ctx.log(f"Mirror download failed ({url}): {exc}", level="WARN")
            dest.unlink(missing_ok=True)
    return False


def _install_apk_to_partition(
    ctx: PortContext,
    apk_src: Path,
    app_name: str,
    partition: str,
    subdir: str,
) -> Path:
    """Copy an APK into ``<partition>/<subdir>/<app_name>/<app_name>.apk`` and register fs entries."""
    app_dir = ctx.port_images / partition / subdir / app_name
    app_dir.mkdir(parents=True, exist_ok=True)
    apk_dst = app_dir / f"{app_name}.apk"
    shutil.copy2(apk_src, apk_dst)
    os.chmod(apk_dst, 0o644)

    ctx.register_fs_entry(
        partition, f"{subdir}/{app_name}", "u:object_r:system_file:s0", uid=0, gid=0, mode="0755"
    )
    ctx.register_fs_entry(
        partition,
        f"{subdir}/{app_name}/{app_name}.apk",
        "u:object_r:system_file:s0",
        uid=0,
        gid=0,
        mode="0644",
    )
    return apk_dst


def ensure_gms_default_permissions(ctx: PortContext) -> bool:
    """Ensure GMS has Bluetooth default-permissions allowlist under ``system_ext``."""
    system_ext_etc = ctx.port_images / "system_ext" / "etc"
    if not system_ext_etc.is_dir():
        return False

    search_dirs = (
        ctx.port_images / "my_product" / "etc" / "default-permissions",
        ctx.port_images / "product" / "etc" / "default-permissions",
        system_ext_etc / "default-permissions",
        ctx.port_images / "system" / "system" / "etc" / "default-permissions",
    )
    for perm_dir in search_dirs:
        if not perm_dir.is_dir():
            continue
        for xml_file in perm_dir.glob("*.xml"):
            try:
                text = xml_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if (
                'package="com.google.android.gms"' in text
                and "android.permission.BLUETOOTH_CONNECT" in text
            ):
                return False

    target_xml = system_ext_etc / "default-permissions" / "default-permissions-coloros-gms.xml"
    target_xml.parent.mkdir(parents=True, exist_ok=True)
    target_xml.write_text(_GMS_DEFAULT_PERMS_XML, encoding="utf-8", newline="\n")
    os.chmod(target_xml, 0o644)
    ctx.register_fs_entry(
        "system_ext",
        "etc/default-permissions/default-permissions-coloros-gms.xml",
        "u:object_r:system_file:s0",
        uid=0,
        gid=0,
        mode="0644",
    )
    ctx.log("Staged GMS Bluetooth default-permissions allowlist", level="INFO")
    return True


def _ensure_phonesky_privapp_permissions(ctx: PortContext) -> None:
    target_xml = (
        ctx.port_images / "product" / "etc" / "permissions" / "privapp-permissions-phonesky.xml"
    )
    target_xml.parent.mkdir(parents=True, exist_ok=True)
    target_xml.write_text(_PHONESKY_PRIVAPP_XML, encoding="utf-8", newline="\n")
    os.chmod(target_xml, 0o644)
    ctx.register_fs_entry(
        "product",
        "etc/permissions/privapp-permissions-phonesky.xml",
        "u:object_r:system_file:s0",
        uid=0,
        gid=0,
        mode="0644",
    )


def _remove_cn_input_methods(images_root: Path) -> None:
    """Remove bundled SogouInput / BaiduInput once Gboard is confirmed present."""
    patterns = (
        "my_product/app/SogouInput*",
        "product/app/SogouInput*",
        "my_stock/app/SogouInput*",
        "my_product/app/BaiduInput*",
        "product/app/BaiduInput*",
        "my_stock/app/BaiduInput*",
    )
    for pattern in patterns:
        for path in images_root.glob(pattern):
            if path.is_symlink() or path.is_file():
                path.unlink(missing_ok=True)
            elif path.is_dir():
                shutil.rmtree(path, ignore_errors=True)


def stage_via(ctx: PortContext) -> Path | None:
    """Stage Via Browser into ``product/app/Via/Via.apk``."""
    if not ctx.config.install_via:
        return None
    if not (ctx.port_images / "product").is_dir():
        return None

    preinstall_dir = ctx.assets_dir / "preinstall"
    via_apk = _find_local_apk(
        [preinstall_dir / "Via.apk", preinstall_dir / "Via"],
        min_bytes=1024,
    )
    if via_apk is None:
        dest = preinstall_dir / "Via.apk"
        ctx.log("Downloading Via Browser APK...", level="INFO")
        ok = _download_via_apkmirror(ctx, "via", dest, min_bytes=500_000)
        if not ok:
            ok = _download_from_mirrors(
                ctx,
                dest,
                [
                    "https://d.apkpure.com/b/APK/mark.via.gp?version=latest",
                    "https://res.viayoo.com/v1/via-release.apk",
                    "https://res.viayoo.com/v1/via-release-cn.apk",
                ],
                min_bytes=500_000,
            )
        if not ok:
            ctx.log(
                "Failed to download Via Browser APK from all mirrors; skipping optional Via preinstall",
                level="WARN",
            )
            return None
        via_apk = dest

    installed = _install_apk_to_partition(ctx, via_apk, "Via", "product", "app")
    ctx.log(f"Preinstalled Via Browser -> {installed}", level="INFO")
    return installed


def stage_play_store(ctx: PortContext) -> Path | None:
    """Preserve donor Phonesky or stage Google Play Store into ``product/priv-app/Phonesky``."""
    if not ctx.config.install_play_store:
        return None
    if not (ctx.port_images / "product").is_dir():
        return None

    for existing in ctx.port_images.rglob("Phonesky.apk"):
        if existing.is_file() and existing.stat().st_size > 5_000_000:
            ctx.log(f"Full Google Play Store already present; keeping {existing}", level="INFO")
            return existing

    preinstall_dir = ctx.assets_dir / "preinstall"
    phonesky_apk = _find_local_apk(
        [preinstall_dir / "Phonesky.apk", preinstall_dir / "Phonesky"],
        min_bytes=1024,
    )
    if phonesky_apk is None:
        dest = preinstall_dir / "Phonesky.apk"
        ctx.log("Downloading Google Play Store (Phonesky.apk)...", level="INFO")
        ok = _download_via_apkmirror(ctx, "phonesky", dest, min_bytes=5_000_000)
        if not ok:
            ver = str(ctx.port_android_version or "")
            if ver.startswith("17"):
                branches = ("cinnamonbun", "baklava", "vic")
            elif ver.startswith("16"):
                branches = ("baklava", "cinnamonbun", "vic")
            else:
                branches = ("cinnamonbun", "baklava", "vic")
            mirrors = [
                f"https://gitlab.com/MindTheGapps/vendor_gapps/-/raw/{b}/arm64/proprietary/product/priv-app/Phonesky/Phonesky.apk"
                for b in branches
            ]
            mirrors.append("https://d.apkpure.com/b/APK/com.android.vending?version=latest")
            ok = _download_from_mirrors(ctx, dest, mirrors, min_bytes=5_000_000)
        if not ok:
            ctx.log(
                "Failed to download Google Play Store (Phonesky.apk) from all mirrors; skipping Play Store preinstall",
                level="WARN",
            )
            return None
        phonesky_apk = dest

    for part in ("my_product", "product", "my_stock", "system/system", "system_ext"):
        stub = ctx.port_images / part / "priv-app" / "GooglePlayServicesUpdater"
        if stub.exists():
            shutil.rmtree(stub, ignore_errors=True)

    installed = _install_apk_to_partition(ctx, phonesky_apk, "Phonesky", "product", "priv-app")
    _ensure_phonesky_privapp_permissions(ctx)

    cn_gms_xml = (
        ctx.port_images / "my_product" / "etc" / "permissions" / "oplus_google_cn_gms_features.xml"
    )
    if cn_gms_xml.is_file():
        lines = cn_gms_xml.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        filtered = [ln for ln in lines if "com.google.android.feature.services_updater" not in ln]
        if len(filtered) != len(lines):
            cn_gms_xml.write_text("".join(filtered), encoding="utf-8")

    ctx.log(f"Preinstalled Google Play Store -> {installed}", level="INFO")
    return installed


def stage_keyboard(ctx: PortContext) -> Path | None:
    """Preserve donor Gboard or stage Gboard (replacing SogouInput/BaiduInput) + GMS BT perms."""
    if not ctx.config.install_keyboard:
        return None
    if not (ctx.port_images / "product").is_dir():
        return None

    try:
        aapt2: Path | None = ctx.resolve_tool("aapt2")
    except FileNotFoundError:
        aapt2 = None

    # 1. Check for existing donor Gboard
    best_gboard: Path | None = None
    best_size = 0
    for pattern in ("LatinImeGoogle*.apk", "Gboard*.apk"):
        for candidate in ctx.port_images.rglob(pattern):
            if candidate.is_file():
                sz = candidate.stat().st_size
                if sz > best_size:
                    best_size = sz
                    best_gboard = candidate

    if best_gboard is not None and best_size > 5_000_000 and _is_valid_ime_apk(best_gboard, aapt2):
        ctx.log(
            f"Full Gboard already present; keeping existing {best_gboard.name}",
            level="INFO",
        )
        _remove_cn_input_methods(ctx.port_images)
        ensure_gms_default_permissions(ctx)
        return best_gboard

    # 2. Local cache -> download fallback
    preinstall_dir = ctx.assets_dir / "preinstall"
    kb_apk = _find_local_apk(
        [
            preinstall_dir / "Gboard.apk",
            preinstall_dir / "Keyboard.apk",
            preinstall_dir / "Gboard",
        ],
        min_bytes=1024,
    )
    if kb_apk is None:
        dest = preinstall_dir / "Gboard.apk"
        ctx.log("Downloading Gboard APK...", level="INFO")
        ok = _download_via_apkmirror(ctx, "gboard", dest, min_bytes=5_000_000) and _is_valid_ime_apk(
            dest, aapt2
        )
        if not ok:
            dest.unlink(missing_ok=True)
            ok = _download_from_mirrors(
                ctx,
                dest,
                ["https://d.apkpure.com/b/APK/com.google.android.inputmethod.latin?version=latest"],
                min_bytes=5_000_000,
            ) and _is_valid_ime_apk(dest, aapt2)
        if ok:
            kb_apk = dest
        else:
            dest.unlink(missing_ok=True)

    if kb_apk is not None:
        installed = _install_apk_to_partition(ctx, kb_apk, "Gboard", "product", "app")
        _remove_cn_input_methods(ctx.port_images)
        ensure_gms_default_permissions(ctx)
        ctx.log(f"Preinstalled Gboard -> {installed}", level="INFO")
        return installed

    ctx.log("Gboard unavailable; keeping existing input method", level="WARN")
    ensure_gms_default_permissions(ctx)
    return None


def resolve_kernelsu_apk(ctx: PortContext) -> Path:
    """Resolve KernelSU Manager APK: local cache -> run_id -> susfs_module_repo -> tiann/KernelSU."""
    preinstall_dir = ctx.assets_dir / "preinstall"
    preinstall_dir.mkdir(parents=True, exist_ok=True)

    run_id = (ctx.config.ksu_manager_run_id or "latest").strip()
    expected_sha = (ctx.config.ksu_manager_sha256 or "").strip()
    cache_name = f"KernelSU-run-{run_id}.apk" if run_id and run_id != "latest" else "KernelSU.apk"

    # 1. Local cache
    candidates = [preinstall_dir / cache_name]
    if cache_name != "KernelSU.apk":
        candidates.append(preinstall_dir / "KernelSU.apk")
    for candidate in candidates:
        if _is_valid_apk(candidate, min_bytes=1024):
            if expected_sha:
                try:
                    verify_sha256(candidate, expected_sha)
                    return candidate
                except ValueError:
                    ctx.log(f"Cached {candidate.name} failed SHA-256 check; re-fetching", level="WARN")
                    candidate.unlink(missing_ok=True)
            else:
                return candidate

    dest = preinstall_dir / cache_name

    # 2. Pinned GitHub Actions run_id (nightly.link)
    if run_id and run_id != "latest":
        nightly_url = f"https://nightly.link/tiann/KernelSU/actions/runs/{run_id}/manager.zip"
        ctx.log(f"Downloading pinned KernelSU Manager (run {run_id})...", level="INFO")
        with tempfile.TemporaryDirectory(prefix="ksu_mgr_", dir=preinstall_dir) as tmp:
            tmp_dir = Path(tmp)
            zip_path = tmp_dir / "manager.zip"
            try:
                download_file(nightly_url, zip_path, verify_zip_archive=True, force=True)
                with zipfile.ZipFile(zip_path, "r") as zf:
                    zf.extractall(tmp_dir / "ext")
                extracted = next((tmp_dir / "ext").rglob("*.apk"), None)
                if extracted is not None and _is_valid_apk(extracted, min_bytes=1024):
                    shutil.move(str(extracted), str(dest))
                    if expected_sha:
                        verify_sha256(dest, expected_sha)
                    return dest
            except Exception as exc:
                ctx.log(f"Pinned KernelSU run {run_id} unavailable: {exc}", level="WARN")
                dest.unlink(missing_ok=True)

    # 3. susfs_module_repo release asset matching KernelSU*.apk
    susfs_repo = (ctx.config.susfs_module_repo or "").strip()
    if susfs_repo and "/" in susfs_repo:
        tag = (ctx.config.kernel_release_tag or "latest").strip()
        if tag == "local":
            tag = "latest"
        try:
            ctx.log(f"Checking {susfs_repo} ({tag}) for KernelSU*.apk...", level="INFO")
            downloaded = download_release_asset(
                susfs_repo,
                r"KernelSU.*\.apk$",
                preinstall_dir,
                tag=tag,
                dest_name="KernelSU.apk",
                expected_sha256=expected_sha,
                verify_zip_archive=True,
                force=True,
            )
            if _is_valid_apk(downloaded, min_bytes=1024):
                return downloaded
        except Exception as exc:
            ctx.log(f"No KernelSU APK in {susfs_repo}: {exc}", level="WARN")

    # 4. tiann/KernelSU latest release
    ctx.log("Downloading KernelSU Manager APK from tiann/KernelSU latest release...", level="INFO")
    downloaded = download_release_asset(
        "tiann/KernelSU",
        r"KernelSU.*\.apk$",
        preinstall_dir,
        tag="latest",
        dest_name="KernelSU.apk",
        expected_sha256=expected_sha,
        verify_zip_archive=True,
        force=True,
    )
    if expected_sha:
        verify_sha256(downloaded, expected_sha)
    verify_zip(downloaded)
    return downloaded


def stage_kernelsu_installer(ctx: PortContext, enabled: bool) -> None:
    """Stage or remove ``coloros_port_ksu_install.{sh,rc}`` under ``system_ext``."""
    sh_rel = "bin/coloros_port_ksu_install.sh"
    rc_rel = "etc/init/coloros_port_ksu_install.rc"
    sh_file = ctx.port_images / "system_ext" / sh_rel
    rc_file = ctx.port_images / "system_ext" / rc_rel

    if not enabled:
        sh_file.unlink(missing_ok=True)
        rc_file.unlink(missing_ok=True)
        return

    if not (ctx.port_images / "system_ext" / "etc").is_dir():
        return

    sh_file.parent.mkdir(parents=True, exist_ok=True)
    rc_file.parent.mkdir(parents=True, exist_ok=True)
    sh_file.write_text(_KSU_INSTALL_SH, encoding="utf-8", newline="\n")
    os.chmod(sh_file, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    rc_file.write_text(_KSU_INSTALL_RC, encoding="utf-8", newline="\n")
    os.chmod(rc_file, 0o644)

    ctx.register_fs_entry(
        "system_ext", sh_rel, "u:object_r:system_file:s0", uid=0, gid=2000, mode="0755"
    )
    ctx.register_fs_entry(
        "system_ext", rc_rel, "u:object_r:system_file:s0", uid=0, gid=0, mode="0644"
    )


def stage_kernelsu(ctx: PortContext) -> Path | None:
    """Stage KernelSU Manager preset APK and one-shot root/su installer service."""
    product_ksu = ctx.port_images / "product" / "app" / "KernelSU"
    preset_dir = ctx.port_images / "system_ext" / "etc" / "ksu_preset"
    preset_apk = preset_dir / "KernelSU.apk"

    if not ctx.config.install_kernelsu:
        if product_ksu.exists():
            shutil.rmtree(product_ksu, ignore_errors=True)
        preset_apk.unlink(missing_ok=True)
        stage_kernelsu_installer(ctx, enabled=False)
        return None

    ksu_apk = resolve_kernelsu_apk(ctx)
    if product_ksu.exists():
        shutil.rmtree(product_ksu, ignore_errors=True)

    preset_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ksu_apk, preset_apk)
    os.chmod(preset_apk, 0o644)
    ctx.register_fs_entry(
        "system_ext", "etc/ksu_preset", "u:object_r:system_file:s0", uid=0, gid=0, mode="0755"
    )
    ctx.register_fs_entry(
        "system_ext",
        "etc/ksu_preset/KernelSU.apk",
        "u:object_r:system_file:s0",
        uid=0,
        gid=0,
        mode="0644",
    )
    stage_kernelsu_installer(ctx, enabled=True)
    ctx.log(f"Staged KernelSU Manager preset -> {preset_apk}", level="INFO")
    return preset_apk


@dataclass(frozen=True)
class DebloatStage:
    """Debloat donor partitions and stage preinstalled apps."""

    name: str = "debloat"
    description: str = "Debloat donor ROM partitions and stage preinstalled apps"

    def run(self, ctx: PortContext) -> None:
        manifest = ctx.data_dir / "donor-debloat.txt"
        if ctx.port_images.is_dir() and manifest.is_file():
            removed = debloat_tool.debloat(ctx.port_images, manifest)
            ctx.log(f"Debloated {len(removed)} donor path(s)", level="INFO")
        else:
            ctx.log(
                f"Skipping donor debloat (images={ctx.port_images.is_dir()}, manifest={manifest.is_file()})",
                level="WARN",
            )

        stage_via(ctx)
        stage_play_store(ctx)
        stage_kernelsu(ctx)
        stage_keyboard(ctx)


STAGE = DebloatStage()
