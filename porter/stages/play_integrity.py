"""Stage: Play Integrity KSU module preset staging and optional TEESimulator integration."""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import download_file, download_release_asset, verify_zip

_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")

PI_INIT_SCRIPT = """#!/system/bin/sh
# Install bundled KernelSU Play Integrity modules once via ksud module install
# so each module's customize.sh runs cleanly (e.g. ksu_susfs bin, ReZygisk, PIF).
MARKER="/data/adb/.coloros_port_pi_inited"
LOG_FILE="/data/adb/coloros_port_pi_init.log"
PRESET_DIR="/system_ext/etc/ksu_preset/modules"
MODULES_DIR="/data/adb/modules"

log() {
    printf '[coloros_port_pi_init] %s\\n' "$*" >> "${LOG_FILE}" 2>/dev/null || true
}

[ -f "${MARKER}" ] && exit 0
[ -d "${PRESET_DIR}" ] || exit 0
[ -d /data/adb ] || mkdir -p /data/adb || exit 0

KSUD=""
_wait=0
while [ "${_wait}" -lt 30 ]; do
    for _cand in /data/adb/ksud /data/adb/ksu/bin/ksud; do
        if [ -x "${_cand}" ]; then
            KSUD="${_cand}"
            break
        fi
    done
    [ -n "${KSUD}" ] && break
    sleep 3
    _wait=$((_wait + 3))
done

if [ -z "${KSUD}" ]; then
    log "ksud not found yet; skipping marker to retry on next boot"
    exit 0
fi

if ! mkdir -p "${MODULES_DIR}" 2>>"${LOG_FILE}"; then
    log "ERROR: failed to create ${MODULES_DIR}"
    exit 1
fi
chmod 0755 /data/adb "${MODULES_DIR}" 2>/dev/null || true

failed=0
for mod_zip in "${PRESET_DIR}"/*.zip; do
    [ -f "${mod_zip}" ] || continue
    mod_base="${mod_zip##*/}"
    mod_id="${mod_base%.zip}"
    mod_dst="${MODULES_DIR}/${mod_id}"
    if [ ! -d "${mod_dst}" ]; then
        if "${KSUD}" module install "${mod_zip}" >> "${LOG_FILE}" 2>&1; then
            log "installed ${mod_id} via ksud"
        else
            log "ERROR: failed to install ${mod_id} from ${mod_zip}"
            failed=$((failed + 1))
            continue
        fi
    else
        log "kept existing ${mod_id}"
    fi
done

if [ -d /system/oplus/teesim ] || [ -d /data/adb/modules/tricky_store ] || [ -d /data/adb/tricky_store ]; then
    for pif_dir in "${MODULES_DIR}"/*; do
        [ -d "${pif_dir}" ] || continue
        for pif_cfg in "${pif_dir}/custom.pif.prop" "${pif_dir}/pif.prop"; do
            if [ -f "${pif_cfg}" ]; then
                if grep -q '^spoofProvider=' "${pif_cfg}" 2>/dev/null; then
                    sed -i 's/^spoofProvider=.*/spoofProvider=0/' "${pif_cfg}" 2>/dev/null || true
                else
                    printf '\\nspoofProvider=0\\n' >> "${pif_cfg}" 2>/dev/null || true
                fi
            fi
        done
        if [ -f "${pif_dir}/custom.pif.json" ]; then
            sed -i 's/"spoofProvider"[[:space:]]*:[[:space:]]*true/"spoofProvider": false/g; s/"spoofProvider"[[:space:]]*:[[:space:]]*"1"/"spoofProvider": "0"/g' \\
                "${pif_dir}/custom.pif.json" 2>/dev/null || true
        fi
    done
fi

restorecon -R /data/adb >/dev/null 2>&1 || true
if [ "${failed}" -eq 0 ]; then
    if touch "${MARKER}" 2>>"${LOG_FILE}"; then
        log "completed successfully"
    else
        log "ERROR: failed to write marker ${MARKER}"
    fi
else
    log "ERROR: ${failed} module(s) failed to install; marker not written"
fi
"""

PI_INIT_RC = """service coloros_port_pi_init /system/bin/sh /system_ext/bin/coloros_port_pi_init.sh
    class late_start
    user root
    group root
    seclabel u:r:su:s0
    disabled
    oneshot

on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true
    start coloros_port_pi_init
"""

TEESIM_DAEMON_SCRIPT = """#!/system/bin/sh
# Launches the TEE simulator control daemon.
case "$(getprop persist.sys.oplus_teesim.enable)" in
    true|1) ;;
    *) echo "teesim: disabled via persist.sys.oplus_teesim.enable" >&2; exit 0 ;;
esac
mkdir -p /data/adb/teesim 2>/dev/null || true
chmod 0700 /data/adb/teesim 2>/dev/null || true
if [ ! -f /data/adb/teesim/config.json ] && [ -f /system/etc/oplus-teesim-config.json ]; then
    cp -f /system/etc/oplus-teesim-config.json /data/adb/teesim/config.json 2>/dev/null || true
    chmod 0600 /data/adb/teesim/config.json 2>/dev/null || true
fi
if [ ! -f /data/adb/teesim/keybox.xml ] && [ -f /system/etc/oplus-teesim-keybox.xml ]; then
    cp -f /system/etc/oplus-teesim-keybox.xml /data/adb/teesim/keybox.xml 2>/dev/null || true
    chmod 0600 /data/adb/teesim/keybox.xml 2>/dev/null || true
fi
ROOT=/system/oplus/teesim
if [ ! -f "$ROOT/classes.dex" ]; then
  echo "teesim: classes.dex missing under $ROOT" >&2
  exit 1
fi
ANDROID_ROOT=/system
ANDROID_DATA=/data
ANDROID_STORAGE=/storage
ANDROID_ART_ROOT=/apex/com.android.art
ANDROID_I18N_ROOT=/apex/com.android.i18n
ANDROID_TZDATA_ROOT=/apex/com.android.tzdata
BOOTCLASSPATH=/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.art/javalib/bouncycastle.jar:/apex/com.android.art/javalib/apache-xml.jar:/system/framework/framework.jar:/system/framework/framework-graphics.jar:/system/framework/framework-location.jar:/system/framework/ext.jar:/system/framework/telephony-common.jar:/system/framework/voip-common.jar:/system/framework/ims-common.jar:/system/framework/framework-ondeviceintelligence-platform.jar:/system/framework/framework-nfc.jar:/system/framework/tcmiface.jar:/system/framework/qcom.fmradio.jar:/system/framework/QPerformance.jar:/system/framework/UxPerformance.jar:/system/framework/WfdCommon.jar:/system/framework/oplus-framework.jar:/system/framework/subsystem-framework.jar:/apex/com.android.i18n/javalib/core-icu4j.jar:/apex/com.android.adservices/javalib/framework-adservices.jar:/apex/com.android.adservices/javalib/framework-sdksandbox.jar:/apex/com.android.appsearch/javalib/framework-appsearch.jar:/apex/com.android.configinfrastructure/javalib/framework-configinfrastructure.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar:/apex/com.android.crashrecovery/javalib/framework-crashrecovery.jar:/apex/com.android.devicelock/javalib/framework-devicelock.jar:/apex/com.android.healthfitness/javalib/framework-healthfitness.jar:/apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar:/apex/com.android.media/javalib/updatable-media.jar:/apex/com.android.mediaprovider/javalib/framework-mediaprovider.jar:/apex/com.android.mediaprovider/javalib/framework-pdf.jar:/apex/com.android.mediaprovider/javalib/framework-pdf-v.jar:/apex/com.android.mediaprovider/javalib/framework-photopicker.jar:/apex/com.android.ondevicepersonalization/javalib/framework-ondevicepersonalization.jar:/apex/com.android.os.statsd/javalib/framework-statsd.jar:/apex/com.android.permission/javalib/framework-permission.jar:/apex/com.android.permission/javalib/framework-permission-s.jar:/apex/com.android.profiling/javalib/framework-profiling.jar:/apex/com.android.scheduling/javalib/framework-scheduling.jar:/apex/com.android.sdkext/javalib/framework-sdkextensions.jar:/apex/com.android.tethering/javalib/framework-connectivity.jar:/apex/com.android.tethering/javalib/framework-connectivity-b.jar:/apex/com.android.tethering/javalib/framework-connectivity-t.jar:/apex/com.android.tethering/javalib/framework-tethering.jar:/apex/com.android.uwb/javalib/framework-ranging.jar:/apex/com.android.uwb/javalib/framework-uwb.jar:/apex/com.android.virt/javalib/framework-virtualization.jar:/apex/com.android.wifi/javalib/framework-wifi.jar
DEX2OATBOOTCLASSPATH=/apex/com.android.art/javalib/core-oj.jar:/apex/com.android.art/javalib/core-libart.jar:/apex/com.android.art/javalib/okhttp.jar:/apex/com.android.art/javalib/bouncycastle.jar:/apex/com.android.art/javalib/apache-xml.jar:/system/framework/framework.jar:/system/framework/framework-graphics.jar:/system/framework/framework-location.jar:/system/framework/ext.jar:/system/framework/telephony-common.jar:/system/framework/voip-common.jar:/system/framework/ims-common.jar:/system/framework/framework-ondeviceintelligence-platform.jar:/system/framework/framework-nfc.jar:/system/framework/tcmiface.jar:/system/framework/qcom.fmradio.jar:/system/framework/QPerformance.jar:/system/framework/UxPerformance.jar:/system/framework/WfdCommon.jar:/system/framework/oplus-framework.jar:/system/framework/subsystem-framework.jar:/apex/com.android.i18n/javalib/core-icu4j.jar
export ANDROID_ROOT ANDROID_DATA ANDROID_STORAGE ANDROID_ART_ROOT ANDROID_I18N_ROOT ANDROID_TZDATA_ROOT BOOTCLASSPATH DEX2OATBOOTCLASSPATH
exec /system/bin/app_process -Djava.class.path="$ROOT/classes.dex" "$ROOT" \\
  --nice-name=teesim org.matrix.teesim.App "$ROOT"
"""

TEESIM_RC = """service oplus_teesim /system/bin/oplus-teesim-daemon
    class main
    user root
    group root
    seclabel u:r:oplus_teesim_daemon:s0
    disabled

on property:sys.boot_completed=1
    start oplus_teesim
"""

TEESIM_PLAT_CIL_BACKFILL_RULES: tuple[str, ...] = (
    "(allow oplus_teesim_daemon apex_art_data_file (file (execute)))",
    "(allow oplus_teesim_daemon keystore_service (service_manager (find)))",
    "(allow oplus_teesim_daemon package_service (service_manager (find)))",
    "(allow oplus_teesim_daemon display_service (service_manager (find)))",
    "(allow oplus_teesim_daemon activity_service (service_manager (find)))",
    "(allow oplus_teesim_daemon settings_service (service_manager (find)))",
    "(allow oplus_teesim_daemon user_service (service_manager (find)))",
    "(allow oplus_teesim_daemon statsdw_socket (sock_file (write)))",
    "(allow oplus_teesim_daemon keystore (process (ptrace getattr getpgid sigchld sigkill sigstop signal)))",
    "(allow oplus_teesim_daemon proc (dir (search getattr open read)))",
    "(allow oplus_teesim_daemon keystore (dir (search getattr open read)))",
    "(allow oplus_teesim_daemon keystore (file (read getattr map open)))",
    "(allow oplus_teesim_daemon keystore (unix_dgram_socket (sendto)))",
    "(allow oplus_teesim_daemon self (capability (sys_ptrace)))",
    "(allow oplus_teesim_daemon self (unix_dgram_socket (create bind connect sendto recvfrom read write getattr setattr getopt setopt shutdown)))",
    "(allow oplus_teesim_daemon adb_data_file (dir (add_name setattr)))",
)

TEESIM_PLAT_CIL_BLOCK = """
; ---- oplus TEE simulator (stage 475) ----
; Dedicated daemon domain, modelled on oplus_identity_updater so init can
; transition into it.  The daemon runs app_process and needs the same platform
; access a system helper has, plus the control-socket/keystore relationships.
(type oplus_teesim_daemon)
(roletype object_r oplus_teesim_daemon)
(type oplus_teesim_daemon_exec)
(roletype object_r oplus_teesim_daemon_exec)
(allow init oplus_teesim_daemon (process (transition)))
(allow init oplus_teesim_daemon (process2 (nosuid_transition)))
(allow init oplus_teesim_daemon_exec (file (read getattr map execute open)))
(allow oplus_teesim_daemon oplus_teesim_daemon_exec (file (entrypoint open read execute execute_no_trans getattr map)))
(allow init oplus_teesim_daemon (process (noatsecure rlimitinh siginh dyntransition)))
(typetransition init oplus_teesim_daemon_exec process oplus_teesim_daemon)

; app_process and standard shell/toolbox executables.
(allow oplus_teesim_daemon zygote_exec (file (read execute open execute_no_trans map getattr)))
(allow oplus_teesim_daemon shell_exec (file (read execute open execute_no_trans map)))
(allow oplus_teesim_daemon toolbox_exec (file (read execute open execute_no_trans map)))
(allow oplus_teesim_daemon system_file (dir (search getattr open read)))
(allow oplus_teesim_daemon system_file (file (read open getattr map execute execute_no_trans)))
(allow oplus_teesim_daemon property_type (file (read open getattr map)))

; Data dir, bridge config and log files.
(allow oplus_teesim_daemon adb_data_file (dir (read search getattr open write create rename remove_name)))
(allow oplus_teesim_daemon adb_data_file (file (read write create getattr setattr open unlink rename map)))
(allow oplus_teesim_daemon adb_data_file (sock_file (read write open getattr setattr create unlink)))
(allow oplus_teesim_daemon system_data_file (dir (read search getattr open)))
(allow oplus_teesim_daemon apex_module_data_file (dir (read search getattr open)))
(allow oplus_teesim_daemon apex_module_data_file (file (read open getattr map)))
(allow oplus_teesim_daemon apex_art_data_file (dir (read search getattr open)))
(allow oplus_teesim_daemon apex_art_data_file (file (read open getattr map execute)))
(allow oplus_teesim_daemon apex_info_file (file (read getattr map open)))
(allow oplus_teesim_daemon servicemanager (binder (call transfer)))
(allow servicemanager oplus_teesim_daemon (binder (transfer)))
(allow oplus_teesim_daemon default_android_service (service_manager (find)))
(allow oplus_teesim_daemon system_server (binder (call transfer)))
(allow system_server oplus_teesim_daemon (binder (transfer)))
(allow oplus_teesim_daemon self (capability (dac_read_search dac_override chown fowner fsetid setgid setuid)))

; Control socket to the legacy keystore daemon.
(allow oplus_teesim_daemon keystore (unix_stream_socket (connectto)))
(allow oplus_teesim_daemon keystore_data_file (dir (search getattr open)))
(allow oplus_teesim_daemon keystore_data_file (sock_file (read write open getattr)))
(allow oplus_teesim_daemon self (unix_stream_socket (connectto)))

; Log reader via liblog; settings command for the identity bridge.
(allow oplus_teesim_daemon logd (unix_stream_socket (connectto)))
(allow oplus_teesim_daemon logdr_socket (sock_file (write)))
(allow oplus_teesim_daemon system_prop (file (read getattr map open)))
(allow oplus_teesim_daemon keystore_service (service_manager (find)))
(allow oplus_teesim_daemon package_service (service_manager (find)))
(allow oplus_teesim_daemon display_service (service_manager (find)))
(allow oplus_teesim_daemon activity_service (service_manager (find)))
(allow oplus_teesim_daemon settings_service (service_manager (find)))
(allow oplus_teesim_daemon user_service (service_manager (find)))
(allow oplus_teesim_daemon statsdw_socket (sock_file (write)))
(allow oplus_teesim_daemon keystore (process (ptrace getattr getpgid sigchld sigkill sigstop signal)))
(allow oplus_teesim_daemon proc (dir (search getattr open read)))
(allow oplus_teesim_daemon keystore (dir (search getattr open read)))
(allow oplus_teesim_daemon keystore (file (read getattr map open)))
(allow oplus_teesim_daemon keystore (unix_dgram_socket (sendto)))
(allow oplus_teesim_daemon self (capability (sys_ptrace)))
(allow oplus_teesim_daemon self (unix_dgram_socket (create bind connect sendto recvfrom read write getattr setattr getopt setopt shutdown)))
(allow oplus_teesim_daemon adb_data_file (dir (add_name setattr)))

; keystore binds the control socket; crash_dump ptrace is the injector.
(allow keystore self (unix_stream_socket (connectto)))
(allow keystore keystore_data_file (dir (getattr search)))
(allow keystore keystore_data_file (sock_file (read write open getattr setattr create unlink)))
(allow keystore oplus_teesim_daemon (unix_stream_socket (connectto)))
(allow crash_dump keystore (process (ptrace sigchld sigkill sigstop signal getattr getpgid)))
(allow keystore adb_data_file (file (read map getattr open)))
(typeattributeset domain (oplus_teesim_daemon))
(typeattributeset file_type (oplus_teesim_daemon_exec))
(typeattributeset exec_type (oplus_teesim_daemon_exec))
(typeattributeset system_file_type (oplus_teesim_daemon_exec))
"""

TEESIM_SYSTEM_EXT_CIL_MARKER = "oplus TEE simulator system_ext additions"
TEESIM_SYSTEM_EXT_CIL_BLOCK = """
; ---- oplus TEE simulator system_ext additions (stage 475) ----
(allow oplus_teesim_daemon oplus_public_data_file (dir (search getattr open read)))
"""


def _read_module_id(mod_zip: Path, fallback: str) -> str:
    """Extract sanitized ``id=...`` from ``module.prop`` inside a KSU module ZIP."""
    try:
        with zipfile.ZipFile(mod_zip, "r") as zf:
            for name in zf.namelist():
                if name == "module.prop" or name.endswith("/module.prop"):
                    raw = zf.read(name).decode("utf-8", errors="ignore")
                    for line in raw.splitlines():
                        if line.startswith("id="):
                            mod_id = _SAFE_ID_RE.sub("_", line[3:].strip())
                            if mod_id:
                                return mod_id
                    break
    except (zipfile.BadZipFile, OSError):
        pass
    return _SAFE_ID_RE.sub("_", fallback)


def _resolve_ksu_module_zip(
    ctx: PortContext,
    *,
    label: str,
    local_glob: str,
    repo: str,
    asset_pattern: str,
    cache_name: str,
    tag: str = "latest",
) -> Path | None:
    """Resolve a KSU module ZIP from local preset dir, cache, or GitHub Releases."""
    preset_src = ctx.work_dir / "devices" / "common" / "ksu_preset"
    if preset_src.is_dir():
        for candidate in sorted(preset_src.glob(local_glob)):
            if candidate.is_file():
                try:
                    verify_zip(candidate)
                    return candidate
                except ValueError:
                    continue

    cache_dir = ctx.assets_dir / "preinstall"
    effective_name = cache_name
    tag_clean = tag.strip()
    if tag_clean and tag_clean not in {"latest", "local"}:
        safe_tag = _SAFE_ID_RE.sub("_", tag_clean)
        if cache_name.endswith(".zip"):
            effective_name = f"{cache_name[:-4]}-{safe_tag}.zip"
        else:
            effective_name = f"{cache_name}-{safe_tag}"

    cached_zip = cache_dir / effective_name
    if cached_zip.is_file():
        try:
            verify_zip(cached_zip)
            return cached_zip
        except ValueError:
            cached_zip.unlink(missing_ok=True)

    if tag_clean == "local":
        ctx.log(
            f"Local {label} module ({local_glob}) not found and tag is 'local'; skipping",
            level="WARN",
        )
        return None

    repo_clean = repo.strip().strip("/")
    if "/" not in repo_clean:
        ctx.log(f"Invalid KSU module repo for {label}: {repo!r}", level="WARN")
        return None

    try:
        return download_release_asset(
            repo_clean,
            asset_pattern,
            cache_dir,
            tag=tag_clean or "latest",
            dest_name=effective_name,
            verify_zip_archive=True,
        )
    except Exception as exc:
        ctx.log(f"Failed to resolve {label} module from {repo_clean}@{tag_clean or 'latest'}: {exc}", level="WARN")
        return None


def stage_play_integrity_preset(ctx: PortContext) -> list[Path]:
    """Stage intact Play Integrity KSU module ZIPs and first-boot installer script/rc."""
    preset_rel = "system_ext/etc/ksu_preset/modules"
    sh_rel = "system_ext/bin/coloros_port_pi_init.sh"
    rc_rel = "system_ext/etc/init/coloros_port_pi_init.rc"

    preset_dir = ctx.port_images / preset_rel
    sh_file = ctx.port_images / sh_rel
    rc_file = ctx.port_images / rc_rel

    if not ctx.config.enable_play_integrity_preset:
        shutil.rmtree(preset_dir, ignore_errors=True)
        sh_file.unlink(missing_ok=True)
        rc_file.unlink(missing_ok=True)
        ctx.log("Play Integrity preset disabled; cleaned up any existing artifacts", level="INFO")
        return []

    if not (ctx.port_images / "system_ext" / "etc").is_dir():
        ctx.log("system_ext/etc not present; skipping Play Integrity preset", level="WARN")
        return []

    shutil.rmtree(preset_dir, ignore_errors=True)
    preset_dir.mkdir(parents=True, exist_ok=True)
    sh_file.parent.mkdir(parents=True, exist_ok=True)
    rc_file.parent.mkdir(parents=True, exist_ok=True)

    kernel_tag = ctx.config.kernel_release_tag.strip() or "latest"
    specs = (
        (
            "susfs4ksu",
            "ksu_module_susfs*.zip",
            ctx.config.susfs_module_repo,
            r'ksu_module_susfs[^"]*\.zip',
            "ksu_module_susfs.zip",
            kernel_tag,
        ),
        (
            "ReZygisk",
            "ReZygisk*.zip",
            ctx.config.rezygisk_repo,
            r'ReZygisk-[^"]*-release\.zip',
            "ReZygisk.zip",
            "latest",
        ),
        (
            "PlayIntegrityFork",
            "PlayIntegrityFork*.zip",
            ctx.config.pif_repo,
            r'PlayIntegrityFork[^"]*\.zip',
            "PlayIntegrityFork.zip",
            "latest",
        ),
    )

    staged_files: list[Path] = []
    staged_rels: list[str] = []

    for label, local_glob, repo, asset_pattern, cache_name, mod_tag in specs:
        mod_zip = _resolve_ksu_module_zip(
            ctx,
            label=label,
            local_glob=local_glob,
            repo=repo,
            asset_pattern=asset_pattern,
            cache_name=cache_name,
            tag=mod_tag,
        )
        if mod_zip is None:
            continue

        mod_id = _read_module_id(mod_zip, label)
        dest_zip = preset_dir / f"{mod_id}.zip"
        shutil.copy2(mod_zip, dest_zip)
        os.chmod(dest_zip, 0o644)
        staged_files.append(dest_zip)
        staged_rels.append(f"etc/ksu_preset/modules/{mod_id}.zip")

    if not staged_files:
        shutil.rmtree(preset_dir, ignore_errors=True)
        sh_file.unlink(missing_ok=True)
        rc_file.unlink(missing_ok=True)
        ksu_preset_parent = ctx.port_images / "system_ext" / "etc" / "ksu_preset"
        try:
            ksu_preset_parent.rmdir()
        except OSError:
            pass
        ctx.log(
            "No Play Integrity preset modules were staged; skipping init script registration",
            level="WARN",
        )
        return []

    ctx.register_fs_entry("system_ext", "etc/ksu_preset", "u:object_r:system_file:s0", 0, 0, "0755")
    ctx.register_fs_entry(
        "system_ext", "etc/ksu_preset/modules", "u:object_r:system_file:s0", 0, 0, "0755"
    )
    for rel in staged_rels:
        ctx.register_fs_entry("system_ext", rel, "u:object_r:system_file:s0", 0, 0, "0644")

    sh_file.write_text(PI_INIT_SCRIPT, encoding="utf-8")
    os.chmod(sh_file, 0o755)

    rc_file.write_text(PI_INIT_RC, encoding="utf-8")
    os.chmod(rc_file, 0o644)

    ctx.register_fs_entry(
        "system_ext", "bin/coloros_port_pi_init.sh", "u:object_r:system_file:s0", 0, 2000, "0755"
    )
    ctx.register_fs_entry(
        "system_ext", "etc/init/coloros_port_pi_init.rc", "u:object_r:system_file:s0", 0, 0, "0644"
    )
    ctx.log(f"Staged Play Integrity KSU preset ({len(staged_files)} module(s))", level="INFO")
    return staged_files


def append_teesim_plat_cil(cil_file: Path) -> None:
    """Idempotently append TEESimulator SELinux rules to ``plat_sepolicy.cil``."""
    content = cil_file.read_text(encoding="utf-8")
    if "oplus_teesim" in content:
        missing: list[str] = []
        for rule in TEESIM_PLAT_CIL_BACKFILL_RULES:
            if rule in content:
                continue
            # Full CIL block already grants execute alongside read/open/getattr/map.
            if (
                rule == "(allow oplus_teesim_daemon apex_art_data_file (file (execute)))"
                and "(allow oplus_teesim_daemon apex_art_data_file (file (read open getattr map execute)))"
                in content
            ):
                continue
            missing.append(rule)
        if missing:
            suffix = "" if content.endswith("\n") else "\n"
            cil_file.write_text(content + suffix + "\n".join(missing) + "\n", encoding="utf-8")
        return

    suffix = "" if content.endswith("\n") else "\n"
    cil_file.write_text(content + suffix + TEESIM_PLAT_CIL_BLOCK, encoding="utf-8")


def append_teesim_system_ext_cil(cil_file: Path) -> None:
    """Idempotently append TEESimulator SELinux rules to ``system_ext_sepolicy.cil``."""
    content = cil_file.read_text(encoding="utf-8")
    if TEESIM_SYSTEM_EXT_CIL_MARKER in content:
        return
    suffix = "" if content.endswith("\n") else "\n"
    cil_file.write_text(content + suffix + TEESIM_SYSTEM_EXT_CIL_BLOCK, encoding="utf-8")


def _ensure_file_context_entries(ctx_file: Path, prefix: str) -> None:
    """Ensure TEESimulator file_contexts entries exist in ``ctx_file``."""
    if not ctx_file.is_file():
        return
    lines = ctx_file.read_text(encoding="utf-8").splitlines()
    text = "\n".join(lines)

    for rel in (
        "bin/oplus-teesim-uds",
        "oplus/teesim(/.*)?",
        "etc/oplus-teesim-config.json",
        "etc/oplus-teesim-keybox.xml",
    ):
        entry = f"{prefix}/{rel}"
        if entry not in text:
            lines.append(f"{entry} u:object_r:system_file:s0")
            text += f"\n{entry}"

    daemon_path = f"{prefix}/bin/oplus-teesim-daemon"
    old_line = f"{daemon_path} u:object_r:su_exec:s0"
    new_line = f"{daemon_path} u:object_r:oplus_teesim_daemon_exec:s0"
    replaced = False
    for idx, line in enumerate(lines):
        if line.strip() == old_line:
            lines[idx] = new_line
            replaced = True
    if not replaced and daemon_path not in text:
        lines.append(new_line)

    ctx_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _sync_odm_sepolicy_hashes(port_images: Path) -> None:
    """Keep ODM precompiled_sepolicy hash copies aligned with framework partitions."""
    mapping = (
        (
            "system/system/etc/selinux/plat_sepolicy_and_mapping.sha256",
            "odm/etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256",
        ),
        (
            "system_ext/etc/selinux/system_ext_sepolicy_and_mapping.sha256",
            "odm/etc/selinux/precompiled_sepolicy.system_ext_sepolicy_and_mapping.sha256",
        ),
        (
            "product/etc/selinux/product_sepolicy_and_mapping.sha256",
            "odm/etc/selinux/precompiled_sepolicy.product_sepolicy_and_mapping.sha256",
        ),
        (
            "system_ext/etc/selinux/plat_sepolicy_and_mapping_debug.sha256",
            "odm/etc/selinux/precompiled_sepolicy_debug.plat_sepolicy_and_mapping.sha256",
        ),
        (
            "system_ext/etc/selinux/system_ext_sepolicy_and_mapping_debug.sha256",
            "odm/etc/selinux/precompiled_sepolicy_debug.system_ext_sepolicy_and_mapping.sha256",
        ),
        (
            "product/etc/selinux/product_sepolicy_and_mapping_debug.sha256",
            "odm/etc/selinux/precompiled_sepolicy_debug.product_sepolicy_and_mapping.sha256",
        ),
    )
    for src_rel, dst_rel in mapping:
        src = port_images / src_rel
        dst = port_images / dst_rel
        if src.is_file() and dst.is_file():
            shutil.copy2(src, dst)


def _resolve_teesim_payload(ctx: PortContext) -> Path | None:
    """Locate or download ``teesim-payload.zip``."""
    local_payload = ctx.work_dir / "devices" / "common" / "oplus_identity_teesim" / "payload.zip"
    if local_payload.is_file():
        return local_payload

    url_or_path = ctx.config.teesim_payload_url.strip()
    if not url_or_path:
        return None

    candidate_path = Path(url_or_path).expanduser()
    if candidate_path.is_file():
        verify_zip(candidate_path)
        return candidate_path

    cached = ctx.assets_dir / "preinstall" / "teesim-payload.zip"
    try:
        ctx.log("Downloading TEESimulator payload.zip...", level="INFO")
        return download_file(url_or_path, cached, verify_zip_archive=True)
    except Exception as exc:
        ctx.log(
            f"TEESimulator payload download failed ({exc}); skipping native integration",
            level="WARN",
        )
        return None


def stage_teesimulator(ctx: PortContext) -> bool:
    """Install optional TEESimulator native payload, keybox, daemon wrapper, and CIL rules."""
    payload_zip = _resolve_teesim_payload(ctx)
    if payload_zip is None:
        ctx.log("TEESimulator payload not configured/found; skipping native integration", level="INFO")
        return False

    arch = "arm64-v8a"
    sys_root = ctx.port_images / "system" / "system"
    teesim_root = sys_root / "oplus" / "teesim"
    bin_dir = sys_root / "bin"
    lib_dir = sys_root / "lib64"
    etc_dir = sys_root / "etc"
    rc_dir = etc_dir / "init"

    with tempfile.TemporaryDirectory(prefix="porter-teesim-") as td:
        payload_dir = Path(td)
        with zipfile.ZipFile(payload_zip, "r") as zf:
            zf.extractall(payload_dir)

        arch_src = payload_dir / arch
        if not arch_src.is_dir():
            ctx.log(f"TEESimulator payload missing {arch}/ directory; skipping", level="WARN")
            return False

        for directory in (bin_dir, lib_dir, rc_dir, teesim_root / arch):
            directory.mkdir(parents=True, exist_ok=True)

        # Persist enable property in available build.prop files
        for prop in (
            ctx.port_images / "product" / "etc" / "build.prop",
            sys_root / "build.prop",
            ctx.port_images / "system_ext" / "etc" / "build.prop",
        ):
            if prop.is_file():
                text = prop.read_text(encoding="utf-8")
                if not re.search(r"^persist\.sys\.oplus_teesim\.enable=", text, re.MULTILINE):
                    suffix = "" if text.endswith("\n") else "\n"
                    prop.write_text(
                        text + suffix + "persist.sys.oplus_teesim.enable=true\n",
                        encoding="utf-8",
                    )

        # Merge ABI payload directory without nesting arm64-v8a/arm64-v8a
        shutil.copytree(arch_src, teesim_root / arch, dirs_exist_ok=True)

        for exec_rel in (
            f"system/system/oplus/teesim/{arch}/inject",
            f"system/system/oplus/teesim/{arch}/teesim-uds",
        ):
            exec_file = ctx.port_images / exec_rel
            if exec_file.is_file():
                os.chmod(exec_file, 0o755)
            ctx.register_fs_entry("system", exec_rel, "u:object_r:system_file:s0", 0, 0, "0755")

        for lib_name in ("libteesim_keymint.so", "libteesim_logcat.so"):
            src_lib = arch_src / lib_name
            if src_lib.is_file():
                dst_lib = lib_dir / lib_name
                shutil.copy2(src_lib, dst_lib)
                os.chmod(dst_lib, 0o644)

        src_uds = arch_src / "teesim-uds"
        if src_uds.is_file():
            dst_uds = bin_dir / "oplus-teesim-uds"
            shutil.copy2(src_uds, dst_uds)
            os.chmod(dst_uds, 0o755)
            ctx.register_fs_entry(
                "system",
                "system/system/bin/oplus-teesim-uds",
                "u:object_r:system_file:s0",
                0,
                0,
                "0755",
            )

        src_dex = payload_dir / "classes.dex"
        if src_dex.is_file():
            dst_dex = teesim_root / "classes.dex"
            shutil.copy2(src_dex, dst_dex)
            os.chmod(dst_dex, 0o644)

        src_cfg = payload_dir / "config.default.json"
        if src_cfg.is_file():
            dst_cfg = etc_dir / "oplus-teesim-config.json"
            shutil.copy2(src_cfg, dst_cfg)
            os.chmod(dst_cfg, 0o644)

    # Optional user-supplied keybox.xml
    keybox_src: Path | None = None
    explicit_kb = ctx.config.pi_keybox_path.strip()
    if explicit_kb:
        kb_candidate = Path(explicit_kb).expanduser()
        if kb_candidate.is_file() and kb_candidate.stat().st_size > 0:
            keybox_src = kb_candidate
    else:
        local_kb = ctx.work_dir / "devices" / "common" / "oplus_identity_teesim" / "keybox.xml"
        if local_kb.is_file() and local_kb.stat().st_size > 0:
            keybox_src = local_kb

    dst_kb = etc_dir / "oplus-teesim-keybox.xml"
    if keybox_src is not None:
        shutil.copy2(keybox_src, dst_kb)
        os.chmod(dst_kb, 0o600)
        ctx.register_fs_entry(
            "system",
            "system/system/etc/oplus-teesim-keybox.xml",
            "u:object_r:system_file:s0",
            0,
            0,
            "0600",
        )
    else:
        dst_kb.unlink(missing_ok=True)

    # Daemon launcher wrapper & init rc
    daemon_bin = bin_dir / "oplus-teesim-daemon"
    daemon_bin.write_text(TEESIM_DAEMON_SCRIPT, encoding="utf-8")
    os.chmod(daemon_bin, 0o755)
    ctx.register_fs_entry(
        "system",
        "system/system/bin/oplus-teesim-daemon",
        "u:object_r:oplus_teesim_daemon_exec:s0",
        0,
        0,
        "0755",
    )

    rc_file = rc_dir / "oplus_teesim.rc"
    rc_file.write_text(TEESIM_RC, encoding="utf-8")
    os.chmod(rc_file, 0o644)
    ctx.register_fs_entry(
        "system",
        "system/system/etc/init/oplus_teesim.rc",
        "u:object_r:system_file:s0",
        0,
        0,
        "0644",
    )

    # SELinux CIL additions (idempotent)
    plat_cil = sys_root / "etc" / "selinux" / "plat_sepolicy.cil"
    if plat_cil.is_file():
        append_teesim_plat_cil(plat_cil)

    system_ext_cil = ctx.port_images / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
    if system_ext_cil.is_file():
        append_teesim_system_ext_cil(system_ext_cil)

    _sync_odm_sepolicy_hashes(ctx.port_images)

    # Keep both image config file_contexts and runtime plat_file_contexts in sync
    _ensure_file_context_entries(ctx.port_images / "config" / "system_file_contexts", "/system/system")
    _ensure_file_context_entries(sys_root / "etc" / "selinux" / "plat_file_contexts", "/system")

    ctx.log("TEESimulator native payload installed", level="INFO")
    return True


@dataclass(frozen=True)
class PlayIntegrityStage:
    """Pipeline stage for Play Integrity KSU module preset and optional TEESimulator."""

    name: str = "play_integrity"
    description: str = "Stage Play Integrity KSU modules, boot installer, and optional TEESimulator"

    def run(self, ctx: PortContext) -> None:
        stage_play_integrity_preset(ctx)
        stage_teesimulator(ctx)


STAGE = PlayIntegrityStage()
