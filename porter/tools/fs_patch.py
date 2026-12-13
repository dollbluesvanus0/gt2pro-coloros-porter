#!/usr/bin/env python3
"""Filesystem config (fs_config) and SELinux file_contexts patchers.

Clean migration of bin/fspatch.py and bin/contextpatch.py into a single module.
"""

from __future__ import annotations

import argparse
from difflib import SequenceMatcher
import os
from pathlib import Path
from re import escape, match
import sys
from typing import Any, Generator

FIX_PERMISSION: dict[str, str] = {
    "/vendor/bin/hw/android.hardware.wifi@1.0": "u:object_r:hal_wifi_default_exec:s0",
    "/system/system/app/*": "u:object_r:system_file:s0",
    "/system/system/priv-app/*": "u:object_r:system_file:s0",
    "/system/system/lib*": "u:object_r:system_lib_file:s0",
    "/system/system/bin/init": "u:object_r:init_exec:s0",
    "/system_ext/lib*": "u:object_r:system_lib_file:s0",
    "/product/lib*": "u:object_r:system_lib_file:s0",
    "/system/system/bin/app_process32": "u:object_r:zygote_exec:s0",
    "/system/system/bin/bootstrap/linker": "u:object_r:system_linker_exec:s0",
    "/system/system/bin/boringssl_self_test32": "u:object_r:boringssl_self_test_exec:s0",
    "/system/system/bin/drmserver": "u:object_r:drmserver_exec:s0",
    "/system/system/bin/linker": "u:object_r:system_linker_exec:s0",
    "/system/system/bin/mediaserver": "u:object_r:mediaserver_exec:s0",
    "/system_ext/bin/sigma_miracasthalservice": "u:object_r:vendor_sigmahal_qti_exec:s0",
    "/system_ext/bin/wfdservice": "u:object_r:vendor_wfdservice_exec:s0",
    "/my_product/vendor/etc/*.xml": "u:object_r:vendor_configs_file:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.charger-V3-service": "u:object_r:hal_charger_oplus_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.charger-V6-service": "u:object_r:hal_charger_oplus_exec:s0",
    r"/odm/bin/hw/android\.hardware\.power\.stats-impl\.oplus": "u:object_r:hal_power_stats_default_exec:s0",
    r"/vendor/etc/permissions/android\.hardware\.hardware_keystore\.xml": "u:object_r:vendor_configs_file:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.nfc_aidl-service": "u:object_r:hal_oplus_nfc_default_exec:s0",
    "/odm/bin/commcenterd": "u:object_r:commcenterd_exec:s0",
    "/odm/bin/hw/mdm_feature": "u:object_r:mdm_feature_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.wifi-aidl-service": "u:object_r:oplus_wifi_aidl_service_exec:s0",
    r"/odm/bin/hw/vendor-oplus-hardware-touch-V2-service": "u:object_r:hal_oplus_touch_aidl_default_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.eid@1\.0-service": "u:object_r:hal_eid_oplus_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.riskdetect-V1-service": "u:object_r:hal_riskdetect_oplus_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.urcc-service": "u:object_r:hal_urcc_default_exec:s0",
    "/odm/bin/hw/virtualcameraprovider": "u:object_r:hal_virtualdevice_camera_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.displaypanelfeature-service": "u:object_r:oplus_hal_displaypanelfeature_exec:s0",
    r"/odm/bin/hw/vendor\.oplus\.hardware\.engcamera@1\.0-service": "u:object_r:engcamera_hidl_exec:s0",
    r"/odm/bin/init\.oplus\.storage\.io_metrics\.sh": "u:object_r:oplus_storage_io_metrics_exec:s0",
    "/system_ext/xbin/xeu_toolbox": "u:object_r:xeu_toolbox_exec:s0",
    "*/etc/init/hw/*.rc": "u:object_r:vendor_configs_file:s0",
    r"/odm/lib/libmsnativefilter\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libmsnativefilter\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/libextendfile\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libextendfile\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.graphics\.common-V5-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.common-V2-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.graphics\.common@1\.0\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.graphics\.allocator-V2-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/vendor\.qti\.hardware\.camera\.offlinecamera-V2-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.camera\.device-V2-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libAlgoInterface\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libAlgoProcess\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.common\.fmq-V1-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/android\.hardware\.camera\.metadata-V2-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/vendor\.oplus\.hardware\.osense\.client-V1-ndk\.so": "u:object_r:same_process_hal_file:s0",
    r"/vendor/lib64/libc\+\+\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/libNamaWrapper\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/vendor\.oplus\.hardware\.sendextcamcmd-V1-service-impl\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/libOplusSecurity\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libNamaWrapper\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/libColorMark\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libColorMark\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libapsyuv\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libyuvwrapper\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/vendor\.oplus\.hardware\.sendextcamcmd-V1-service-impl\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libOplusSecurity\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib/libFilterWrapper\.so": "u:object_r:same_process_hal_file:s0",
    r"/odm/lib64/libFilterWrapper\.so": "u:object_r:same_process_hal_file:s0",
    "/odm/lib64/libaiboost*.so": "u:object_r:same_process_hal_file:s0",
    "/odm/lib64/aiframe/*.so": "u:object_r:same_process_hal_file:s0",
    "/odm/lib64/aiframe/cdsp/*signed/*.so": "u:object_r:same_process_hal_file:s0",
    "/system/system/bin/pif-updater": "u:object_r:pif_updater_exec:s0",
    "/system/system/bin/resetprop": "u:object_r:pif_updater_exec:s0",
    "/system/system/bin/sensitiveprops.sh": "u:object_r:pif_updater_exec:s0",
    "/odm/etc/camera/config/*": "u:object_r:vendor_configs_file:s0",
    r"/vendor/lib64/vendor\.oplus\.hardware\.sendextcamcmd-V1-ndk_platform\.so": "u:object_r:same_process_hal_file:s0",
    "/vendor/bin/qfp-daemon": "u:object_r:vendor_qfp-daemon_exec:s0",
    "/vendor/etc/init/*": "u:object_r:vendor_configs_file:s0",
    "/vendor/app/*": "u:object_r:vendor_app_file:s0",
    "/vendor/bin/hw/vendor-oplus-hardware-performance-V1-service": "u:object_r:hal_oplus_performance_default_exec:s0",
}

fix_permission = FIX_PERMISSION


# ---------------------------------------------------------------------------
# fs_config patching (migrated from bin/fspatch.py)
# ---------------------------------------------------------------------------


def scanfs(file: str | os.PathLike[str]) -> dict[str, list[str]]:
    filesystem_config: dict[str, list[str]] = {}
    with open(file, "r", encoding="utf-8") as file_:
        for line in file_.readlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                filepath, *other = stripped.split()
            except ValueError:
                print(f"[W] Skip {line}")
                continue
            filesystem_config[filepath] = other
            if (length := len(other)) > 4:
                print(f"[W] {line[0]} has too much data-{length}.")
    return filesystem_config


def scan_fs_dir(folder: str) -> Generator[str, None, None]:
    basename = os.path.basename(folder)
    allfiles = [
        "/",
        "/lost+found",
        f"/{basename}/lost+found",
        f"/{basename}/",
    ]
    if os.name == "nt":
        yield basename.replace("\\", "")
    elif os.name == "posix":
        yield basename.replace("/", "")
    else:
        yield basename
    for root, dirs, files in os.walk(folder, topdown=True):
        dirs[:] = [d for d in dirs if d not in (".git", ".repo", ".svn", "__pycache__")]
        for dir_ in dirs:
            yield os.path.join(root, dir_).replace(folder, basename).replace("\\", "/")
        for file in files:
            yield os.path.join(root, file).replace(folder, basename).replace("\\", "/")
        for rv in allfiles:
            yield rv


def islink(file: str) -> str:
    if os.name == "nt":
        if not os.path.isdir(file):
            with open(file, "rb") as f:
                if f.read(10) == b"!<symlink>":
                    return f.read().decode("utf-16")[:-1]
                return ""
    elif os.name == "posix":
        if os.path.islink(file):
            return os.readlink(file)
        return ""
    return ""


def fs_patch(fs_file: dict[str, list[str]], dir_path: str | os.PathLike[str]) -> tuple[dict[str, list[str]], int]:
    dir_str = os.fspath(dir_path)
    new_fs: dict[str, list[str]] = {}
    new_add = 0
    r_fs: dict[str, int] = {}
    print(f"FsPatcher: Load origin {len(fs_file)} entries")
    for entry in scan_fs_dir(os.path.abspath(dir_str)):
        if not entry.isprintable():
            entry = "".join(c if c.isprintable() else "*" for c in entry)
        if " " in entry:
            entry = entry.replace(" ", "*")
        if fs_file.get(entry):
            new_fs[entry] = fs_file[entry]
        else:
            if r_fs.get(entry):
                continue
            if os.name == "nt":
                filepath = os.path.abspath(
                    dir_str + os.sep + ".." + os.sep + entry.replace("/", "\\")
                )
            else:
                filepath = os.path.abspath(dir_str + os.sep + ".." + os.sep + entry)
            if os.path.isdir(filepath):
                uid = "0"
                if (
                    "system/bin" in entry
                    or "system/xbin" in entry
                    or "vendor/bin" in entry
                    or "system_ext/xbin" in entry
                    or "system_ext/bin" in entry
                ):
                    gid = "2000"
                else:
                    gid = "0"
                mode = "0755"
                config = [uid, gid, mode]
            elif not os.path.exists(filepath):
                config = ["0", "0", "0755"]
            elif islink(filepath):
                uid = "0"
                if (
                    ("system/bin" in entry)
                    or ("system/xbin" in entry)
                    or ("vendor/bin" in entry)
                    or ("system_ext/xbin" in entry)
                ):
                    gid = "2000"
                else:
                    gid = "0"
                if ("/bin" in entry) or ("/xbin" in entry):
                    mode = "0755"
                elif ".sh" in entry:
                    mode = "0750"
                else:
                    mode = "0644"
                link = islink(filepath)
                config = [uid, gid, mode, link]
            elif ("/bin" in entry) or ("/xbin" in entry):
                uid = "0"
                mode = "0755"
                if (
                    ("system/bin" in entry)
                    or ("system/xbin" in entry)
                    or ("vendor/bin" in entry)
                    or ("system_ext/xbin" in entry)
                ):
                    gid = "2000"
                else:
                    gid = "0"
                if ".sh" in entry:
                    mode = "0750"
                else:
                    for s in (
                        "/bin/su",
                        "/xbin/su",
                        "disable_selinux.sh",
                        "daemon",
                        "ext/.su",
                        "install-recovery",
                        "installed_su",
                        "bin/rw-system.sh",
                        "bin/getSPL",
                    ):
                        if s in entry:
                            mode = "0755"
                config = [uid, gid, mode]
            else:
                uid = "0"
                gid = "0"
                mode = "0644"
                config = [uid, gid, mode]
            print(f"Add [{entry}{config}]")
            r_fs[entry] = 1
            new_add += 1
            new_fs[entry] = config
    return new_fs, new_add


def patch_fs_config(dir_path: str | os.PathLike[str], fs_config: str | os.PathLike[str]) -> int:
    fs_config_path = os.path.abspath(os.fspath(fs_config))
    new_fs, new_add = fs_patch(scanfs(fs_config_path), dir_path)
    with open(fs_config_path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(
            [key + " " + " ".join(new_fs[key]) + "\n" for key in sorted(new_fs.keys())]
        )
    print(f"FsPatcher: Add {new_add} entries")
    return new_add


# ---------------------------------------------------------------------------
# SELinux file_contexts patching (migrated from bin/contextpatch.py)
# ---------------------------------------------------------------------------


def scan_context(file: str | os.PathLike[str]) -> dict[str, list[str]]:
    context: dict[str, list[str]] = {}
    with open(file, "r", encoding="utf-8") as file_:
        for line in file_.readlines():
            stripped = line.strip()
            if not stripped:
                continue
            filepath, *other = stripped.split()
            filepath = filepath.replace(r"\@", "@")
            context[filepath] = other
            if len(other) > 1:
                print(f"[Warn] {line[0]} has too much data.Skip.")
                del context[filepath]
    return context


def scan_context_dir(folder: str) -> Generator[str, Any, Any]:
    part_name = os.path.basename(folder)
    allfiles = [
        "/",
        "/lost+found",
        f"/{part_name}",
        f"/{part_name}/",
        f"/{part_name}/lost+found",
    ]
    for root, dirs, files in os.walk(folder, topdown=True):
        dirs[:] = [d for d in dirs if d not in (".git", ".repo", ".svn", "__pycache__")]
        for dir_ in dirs:
            yield os.path.join(root, dir_).replace(folder, "/" + part_name).replace("\\", "/")
        for file in files:
            yield os.path.join(root, file).replace(folder, "/" + part_name).replace("\\", "/")
        for rv in allfiles:
            yield rv


def str_to_selinux(string: str) -> str:
    return escape(string).replace("\\-", "-")


def context_patch(fs_file: dict[str, list[str]], dir_path: str | os.PathLike[str]) -> tuple[dict[str, list[str]], int]:
    dir_str = os.fspath(dir_path)
    new_fs: dict[str, list[str]] = {}
    r_new_fs: dict[str, list[str]] = {}
    add_new = 0
    print(f"ContextPatcher: Load origin {len(fs_file)} entries")

    if dir_str.endswith("system_dlkm"):
        permission_d = ["u:object_r:system_dlkm_file:s0"]
    elif dir_str.endswith(("odm", "vendor", "vendor_dlkm")):
        permission_d = ["u:object_r:vendor_file:s0"]
    else:
        permission_d = ["u:object_r:system_file:s0"]

    for entry in scan_context_dir(os.path.abspath(dir_str)):
        if not entry.isprintable():
            entry = "".join(c if c.isprintable() else "*" for c in entry)
        if " " in entry:
            entry = entry.replace(" ", "*")
        entry = str_to_selinux(entry)

        # Skip non-ASCII paths (mkfs.erofs rejects non-ASCII file_contexts)
        if any(ord(ch) > 127 for ch in entry):
            continue

        if fs_file.get(entry):
            new_fs[entry] = fs_file[entry]
        else:
            permission: list[str] | None = None
            if r_new_fs.get(entry):
                continue
            if entry:
                for pattern_key, label in FIX_PERMISSION.items():
                    pattern = pattern_key.replace("*", ".*")
                    if entry == pattern or match(pattern, entry):
                        permission = [label]
                        break
                if not permission:
                    parent_path = os.path.dirname(entry)
                    for existing_path in fs_file.keys():
                        if SequenceMatcher(None, parent_path, existing_path).quick_ratio() >= 0.8:
                            if existing_path == parent_path:
                                continue
                            permission = fs_file[existing_path]
                            break
            if not permission:
                permission = permission_d
            print(f"Add {entry} {permission}")
            add_new += 1
            r_new_fs[entry] = permission
            new_fs[entry] = permission
    return new_fs, add_new


def patch_file_contexts(dir_path: str | os.PathLike[str], file_contexts: str | os.PathLike[str]) -> int:
    contexts_path = os.path.abspath(os.fspath(file_contexts))
    new_fs, add_new = context_patch(scan_context(contexts_path), dir_path)
    with open(contexts_path, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(
            [key + " " + " ".join(new_fs[key]) + "\n" for key in sorted(new_fs.keys())]
        )
    print(f"ContextPatcher: Add {add_new} entries")
    return add_new


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)

    fs_parser = subparsers.add_parser("fs", help="Patch fs_config for an extracted partition directory")
    fs_parser.add_argument("folder", type=Path)
    fs_parser.add_argument("fs_config", type=Path)

    ctx_parser = subparsers.add_parser("context", help="Patch SELinux file_contexts for an extracted partition directory")
    ctx_parser.add_argument("folder", type=Path)
    ctx_parser.add_argument("file_contexts", type=Path)

    args = parser.parse_args(argv)
    if args.mode == "fs":
        patch_fs_config(args.folder, args.fs_config)
    else:
        patch_file_contexts(args.folder, args.file_contexts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
