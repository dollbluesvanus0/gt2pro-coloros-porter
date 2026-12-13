"""Unit tests for porter.stages.kernel and porter.stages.play_integrity."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from porter.config import PortConfig
from porter.context import PortContext
from porter.stages import Stage
from porter.stages.kernel import (
    FALLBACK_ANYKERNEL_PATTERN,
    PRIMARY_ANYKERNEL_PATTERN,
    STAGE as KERNEL_STAGE,
    resolve_kernel_source,
)
from porter.stages.play_integrity import (
    STAGE as PI_STAGE,
    TEESIM_PLAT_CIL_BACKFILL_RULES,
    append_teesim_plat_cil,
    append_teesim_system_ext_cil,
    stage_play_integrity_preset,
    stage_teesimulator,
)


def _make_zip(dest: Path, files: dict[str, bytes | str]) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return dest


def _make_vbmeta(dest: Path, flags: int = 0) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray(256)
    buf[0:4] = b"AVB0"
    buf[123] = flags
    dest.write_bytes(bytes(buf))
    return dest


def _make_fake_magiskboot(bin_dir: Path, log_file: Path) -> Path:
    """Create an executable fake magiskboot script that records calls and simulates unpack/repack."""
    tool = bin_dir / "linux-x86_64" / "magiskboot"
    tool.parent.mkdir(parents=True, exist_ok=True)
    script = f"""#!/bin/sh
set -e
printf '%s\\n' "$*" >> "{log_file}"
cmd="$1"
shift
case "$cmd" in
    unpack)
        # Skip optional -h
        [ "$1" = "-h" ] && shift
        img="$1"
        printf 'OLD_KERNEL' > kernel
        if [ "$img" = "vendor_boot.img" ]; then
            printf 'OLD_DTB' > dtb
        fi
        ;;
    repack)
        img="$1"
        out="$2"
        if [ "$img" = "vendor_boot.img" ]; then
            cat dtb > "$out"
        else
            cat kernel > "$out"
        fi
        ;;
esac
"""
    tool.write_text(script, encoding="utf-8")
    os.chmod(tool, 0o755)
    return tool


class TestKernelStage(unittest.TestCase):
    def test_stage_protocol(self) -> None:
        self.assertIsInstance(KERNEL_STAGE, Stage)
        self.assertEqual(KERNEL_STAGE.name, "kernel")
        self.assertTrue(KERNEL_STAGE.description)

    def test_release_tag_kernel_resolution_primary_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(
                kernel_release_tag="v2026.05.01",
                susfs_module_repo="owner/kernel-repo",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()

            ak_zip = _make_zip(
                ctx.assets_dir / "preinstall" / "AnyKernel3-RealmeGT2Pro-KSU-SUSFS-v1.zip",
                {"anykernel.sh": "#!/bin/sh\n", "Image": b"KERNEL_BYTES"},
            )

            with mock.patch(
                "porter.stages.kernel.download_release_asset",
                return_value=ak_zip,
            ) as mock_dl:
                resolved = resolve_kernel_source(ctx)

            self.assertEqual(resolved, ak_zip)
            mock_dl.assert_called_once_with(
                "owner/kernel-repo",
                PRIMARY_ANYKERNEL_PATTERN,
                ctx.assets_dir / "preinstall",
                tag="v2026.05.01",
                verify_zip_archive=True,
            )

            # Fallback pattern when primary raises LookupError
            fallback_zip = _make_zip(
                ctx.assets_dir / "preinstall" / "AnyKernel3-generic.zip",
                {"anykernel.sh": "#!/bin/sh\n", "Image": b"KERNEL_BYTES"},
            )
            with mock.patch(
                "porter.stages.kernel.download_release_asset",
                side_effect=[LookupError("primary missing"), fallback_zip],
            ) as mock_dl2:
                resolved2 = resolve_kernel_source(ctx)

            self.assertEqual(resolved2, fallback_zip)
            self.assertEqual(mock_dl2.call_count, 2)
            self.assertEqual(mock_dl2.call_args_list[1].args[1], FALLBACK_ANYKERNEL_PATTERN)

    def test_local_tag_skips_github_download(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(kernel_release_tag="local")
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()

            with mock.patch("porter.stages.kernel.download_release_asset") as mock_dl:
                resolved = resolve_kernel_source(ctx)

            self.assertIsNone(resolved)
            mock_dl.assert_not_called()

    def test_vendor_boot_skipped_when_no_dtb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_file = root / "magiskboot.log"

            ak_zip = _make_zip(
                root / "AnyKernel3-no-dtb.zip",
                {
                    "anykernel.sh": "#!/bin/sh\n",
                    "Image.gz": b"NEW_CUSTOM_KERNEL",
                    "dtbo.img": b"NEW_DTBO_IMG",
                },
            )
            cfg = PortConfig(
                custom_kernel=str(ak_zip),
                kernel_release_tag="local",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()
            _make_fake_magiskboot(ctx.bin_dir, log_file)

            (ctx.base_images / "boot.img").write_bytes(b"ANDROID!stock_boot")
            (ctx.base_images / "vendor_boot.img").write_bytes(b"ORIGINAL_VENDOR_BOOT")
            vbmeta = _make_vbmeta(ctx.base_images / "vbmeta.img", flags=0)
            vbmeta_sys = _make_vbmeta(ctx.base_images / "vbmeta_system.img", flags=0)

            KERNEL_STAGE.run(ctx)

            # boot.img repacked with new kernel, dtbo.img staged from AnyKernel3
            self.assertEqual((ctx.base_images / "boot.img").read_bytes(), b"NEW_CUSTOM_KERNEL")
            self.assertEqual((ctx.base_images / "dtbo.img").read_bytes(), b"NEW_DTBO_IMG")

            # vendor_boot.img must NOT be touched or passed to magiskboot
            self.assertEqual(
                (ctx.base_images / "vendor_boot.img").read_bytes(),
                b"ORIGINAL_VENDOR_BOOT",
            )
            calls = log_file.read_text(encoding="utf-8")
            self.assertIn("unpack -h boot.img", calls)
            self.assertNotIn("vendor_boot.img", calls)

            # vbmeta*.img AVB flags disabled (0x03 at offset 123)
            self.assertEqual(vbmeta.read_bytes()[123], 0x03)
            self.assertEqual(vbmeta_sys.read_bytes()[123], 0x03)

    def test_vendor_boot_repacked_when_dtb_present_and_custom_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log_file = root / "magiskboot.log"

            ak_zip = _make_zip(
                root / "AnyKernel3-with-dtb.zip",
                {
                    "anykernel.sh": "#!/bin/sh\n",
                    "Image": b"KERNEL_WITH_DTB",
                    "dtb": b"NEW_DTB_PAYLOAD",
                },
            )
            rec_zip = _make_zip(root / "twrp.zip", {"recovery.img": b"CUSTOM_RECOVERY"})
            custom_dtbo = root / "override_dtbo.img"
            custom_dtbo.write_bytes(b"EXPLICIT_DTBO")

            cfg = PortConfig(
                custom_kernel=str(ak_zip),
                custom_recovery=str(rec_zip),
                custom_dtbo=str(custom_dtbo),
                kernel_release_tag="local",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()
            _make_fake_magiskboot(ctx.bin_dir, log_file)

            (ctx.base_images / "boot.img").write_bytes(b"ANDROID!stock_boot")
            (ctx.base_images / "vendor_boot.img").write_bytes(b"ORIGINAL_VENDOR_BOOT")

            KERNEL_STAGE.run(ctx)

            self.assertEqual((ctx.base_images / "boot.img").read_bytes(), b"KERNEL_WITH_DTB")
            self.assertEqual((ctx.base_images / "vendor_boot.img").read_bytes(), b"NEW_DTB_PAYLOAD")
            self.assertEqual((ctx.base_images / "recovery.img").read_bytes(), b"CUSTOM_RECOVERY")
            self.assertEqual((ctx.base_images / "dtbo.img").read_bytes(), b"EXPLICIT_DTBO")
            calls = log_file.read_text(encoding="utf-8")
            self.assertIn("unpack -h vendor_boot.img", calls)


class TestPlayIntegrityStage(unittest.TestCase):
    def test_stage_protocol(self) -> None:
        self.assertIsInstance(PI_STAGE, Stage)
        self.assertEqual(PI_STAGE.name, "play_integrity")
        self.assertTrue(PI_STAGE.description)

    def test_play_integrity_zip_staging_script_syntax_and_runtime_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(
                enable_play_integrity_preset=True,
                kernel_release_tag="v2026.05.01",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()
            (ctx.port_images / "system_ext" / "etc").mkdir(parents=True, exist_ok=True)

            # Prepare 3 mock release module ZIPs
            dl_dir = root / "mock_downloads"
            susfs_zip = _make_zip(
                dl_dir / "ksu_module_susfs.zip",
                {"module.prop": "id=susfs4ksu\nname=SUSFS\n", "customize.sh": "echo susfs\n"},
            )
            rezygisk_zip = _make_zip(
                dl_dir / "ReZygisk.zip",
                {"module.prop": "id=rezygisk\nname=ReZygisk\n", "customize.sh": "echo rezygisk\n"},
            )
            pif_zip = _make_zip(
                dl_dir / "PlayIntegrityFork.zip",
                {"module.prop": "id=playintegrityfix\nname=PIF\n", "customize.sh": "echo pif\n"},
            )

            def _fake_download(repo: str, pattern: str, dest_dir: Path, **kwargs: object) -> Path:
                if "susfs" in pattern:
                    self.assertEqual(kwargs.get("tag"), "v2026.05.01")
                    return susfs_zip
                if "ReZygisk" in pattern:
                    self.assertEqual(kwargs.get("tag"), "latest")
                    return rezygisk_zip
                if "PlayIntegrityFork" in pattern:
                    self.assertEqual(kwargs.get("tag"), "latest")
                    return pif_zip
                raise AssertionError(f"Unexpected pattern: {pattern}")

            with mock.patch(
                "porter.stages.play_integrity.download_release_asset",
                side_effect=_fake_download,
            ):
                staged = stage_play_integrity_preset(ctx)

            self.assertEqual(len(staged), 3)
            modules_dir = ctx.port_images / "system_ext" / "etc" / "ksu_preset" / "modules"
            for mod_id in ("susfs4ksu", "rezygisk", "playintegrityfix"):
                zpath = modules_dir / f"{mod_id}.zip"
                self.assertTrue(zpath.is_file(), f"Missing staged zip {zpath}")
                self.assertTrue(zipfile.is_zipfile(zpath))
                self.assertEqual(stat.S_IMODE(zpath.stat().st_mode), 0o644)

            # Verify fs_config & file_contexts registrations
            fs_cfg = (ctx.port_images / "config" / "system_ext_fs_config").read_text(encoding="utf-8")
            self.assertIn("system_ext/etc/ksu_preset/modules/susfs4ksu.zip 0 0 0644", fs_cfg)
            self.assertIn("system_ext/etc/ksu_preset/modules/rezygisk.zip 0 0 0644", fs_cfg)
            self.assertIn("system_ext/etc/ksu_preset/modules/playintegrityfix.zip 0 0 0644", fs_cfg)
            self.assertIn("system_ext/bin/coloros_port_pi_init.sh 0 2000 0755", fs_cfg)
            self.assertIn("system_ext/etc/init/coloros_port_pi_init.rc 0 0 0644", fs_cfg)

            # Verify init .rc contents
            rc_text = (
                ctx.port_images / "system_ext" / "etc" / "init" / "coloros_port_pi_init.rc"
            ).read_text(encoding="utf-8")
            self.assertIn("class late_start", rc_text)
            self.assertIn("user root", rc_text)
            self.assertIn("group root", rc_text)
            self.assertIn("seclabel u:r:su:s0", rc_text)
            self.assertIn(
                "on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true",
                rc_text,
            )

            # Verify `sh -n` syntax check on coloros_port_pi_init.sh
            sh_path = ctx.port_images / "system_ext" / "bin" / "coloros_port_pi_init.sh"
            self.assertTrue(sh_path.is_file())
            self.assertEqual(stat.S_IMODE(sh_path.stat().st_mode), 0o755)
            syntax_res = subprocess.run(
                ["sh", "-n", str(sh_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                syntax_res.returncode,
                0,
                f"sh -n failed on coloros_port_pi_init.sh: {syntax_res.stderr}",
            )

            sh_text = sh_path.read_text(encoding="utf-8")
            self.assertIn('"${KSUD}" module install "${mod_zip}"', sh_text)
            self.assertIn("/data/adb/.coloros_port_pi_inited", sh_text)
            self.assertIn("/data/adb/coloros_port_pi_init.log", sh_text)
            self.assertIn(
                "[ -d /system/oplus/teesim ] || [ -d /data/adb/modules/tricky_store ] || [ -d /data/adb/tricky_store ]",
                sh_text,
            )

            # Runtime simulation of coloros_port_pi_init.sh in sandboxed temp dirs:
            # 1) Without teesim/tricky_store -> spoofProvider stays 1
            # 2) With tricky_store -> spoofProvider set to 0
            for with_tricky_store in (False, True):
                sandbox = root / f"sandbox_{with_tricky_store}"
                fake_adb = sandbox / "data_adb"
                fake_sys = sandbox / "system"
                fake_adb.mkdir(parents=True)
                fake_sys.mkdir(parents=True)

                if with_tricky_store:
                    (fake_adb / "tricky_store").mkdir(parents=True)

                ksud_log = sandbox / "ksud_calls.log"
                fake_ksud = fake_adb / "ksud"
                fake_ksud.write_text(
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{ksud_log}"\n'
                    'if [ "$1" = "module" ] && [ "$2" = "install" ]; then\n'
                    '  mod_base="${3##*/}"\n'
                    '  mod_id="${mod_base%.zip}"\n'
                    f'  mkdir -p "{fake_adb}/modules/$mod_id"\n'
                    '  if [ "$mod_id" = "playintegrityfix" ]; then\n'
                    f'    printf "spoofProvider=1\\n" > "{fake_adb}/modules/$mod_id/custom.pif.prop"\n'
                    f'    printf \'{{"spoofProvider": true}}\\n\' > "{fake_adb}/modules/$mod_id/custom.pif.json"\n'
                    "  fi\n"
                    "fi\n",
                    encoding="utf-8",
                )
                os.chmod(fake_ksud, 0o755)

                patched_sh = sandbox / "pi_init_test.sh"
                patched_body = (
                    sh_text.replace("#!/system/bin/sh", "#!/bin/sh", 1)
                    .replace("/data/adb", str(fake_adb))
                    .replace("/system_ext/etc/ksu_preset/modules", str(modules_dir))
                    .replace("/system/oplus/teesim", str(fake_sys / "oplus" / "teesim"))
                )
                patched_sh.write_text(patched_body, encoding="utf-8")
                os.chmod(patched_sh, 0o755)

                run_res = subprocess.run(
                    ["sh", str(patched_sh)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(run_res.returncode, 0, run_res.stderr)
                self.assertTrue((fake_adb / ".coloros_port_pi_inited").is_file())
                self.assertTrue((fake_adb / "coloros_port_pi_init.log").is_file())

                ksud_calls = ksud_log.read_text(encoding="utf-8")
                self.assertIn("module install", ksud_calls)
                self.assertIn("susfs4ksu.zip", ksud_calls)
                self.assertIn("rezygisk.zip", ksud_calls)
                self.assertIn("playintegrityfix.zip", ksud_calls)

                pif_prop = (fake_adb / "modules" / "playintegrityfix" / "custom.pif.prop").read_text(
                    encoding="utf-8"
                )
                pif_json = (fake_adb / "modules" / "playintegrityfix" / "custom.pif.json").read_text(
                    encoding="utf-8"
                )
                if with_tricky_store:
                    self.assertIn("spoofProvider=0", pif_prop)
                    self.assertIn('"spoofProvider": false', pif_json)
                else:
                    self.assertIn("spoofProvider=1", pif_prop)
                    self.assertIn('"spoofProvider": true', pif_json)

    def test_zero_modules_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(enable_play_integrity_preset=True)
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()
            (ctx.port_images / "system_ext" / "etc").mkdir(parents=True, exist_ok=True)

            with mock.patch(
                "porter.stages.play_integrity.download_release_asset",
                side_effect=LookupError("no assets"),
            ):
                staged = stage_play_integrity_preset(ctx)

            self.assertEqual(staged, [])
            self.assertFalse((ctx.port_images / "system_ext" / "etc" / "ksu_preset").exists())
            self.assertFalse(
                (ctx.port_images / "system_ext" / "bin" / "coloros_port_pi_init.sh").exists()
            )
            self.assertFalse(
                (ctx.port_images / "system_ext" / "etc" / "init" / "coloros_port_pi_init.rc").exists()
            )
            self.assertFalse((ctx.port_images / "config" / "system_ext_fs_config").exists())
            self.assertFalse((ctx.port_images / "config" / "system_ext_file_contexts").exists())

    def test_teesimulator_keybox_daemon_and_cil_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload_zip = _make_zip(
                root / "teesim-payload.zip",
                {
                    "arm64-v8a/inject": b"ELF_INJECT",
                    "arm64-v8a/teesim-uds": b"ELF_UDS",
                    "arm64-v8a/libteesim_keymint.so": b"ELF_KEYMINT",
                    "arm64-v8a/libteesim_logcat.so": b"ELF_LOGCAT",
                    "classes.dex": b"DEX_BYTES",
                    "config.default.json": '{"packages": ["com.google.android.gms"]}\n',
                },
            )
            keybox = root / "keybox.xml"
            keybox.write_text("<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes></AndroidAttestation>\n", encoding="utf-8")

            cfg = PortConfig(
                enable_play_integrity_preset=False,
                teesim_payload_url=str(payload_zip),
                pi_keybox_path=str(keybox),
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()

            plat_cil = ctx.port_images / "system" / "system" / "etc" / "selinux" / "plat_sepolicy.cil"
            plat_cil.parent.mkdir(parents=True, exist_ok=True)
            plat_cil.write_text("; base plat policy\n", encoding="utf-8")

            sys_ext_cil = ctx.port_images / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
            sys_ext_cil.parent.mkdir(parents=True, exist_ok=True)
            sys_ext_cil.write_text("; base system_ext policy\n", encoding="utf-8")

            plat_fc = ctx.port_images / "system" / "system" / "etc" / "selinux" / "plat_file_contexts"
            plat_fc.write_text("/system/bin/oplus-teesim-daemon u:object_r:su_exec:s0\n", encoding="utf-8")

            # First run
            self.assertTrue(stage_teesimulator(ctx))

            dst_kb = ctx.port_images / "system" / "system" / "etc" / "oplus-teesim-keybox.xml"
            self.assertTrue(dst_kb.is_file())
            self.assertEqual(stat.S_IMODE(dst_kb.stat().st_mode), 0o600)

            fs_cfg = (ctx.port_images / "config" / "system_fs_config").read_text(encoding="utf-8")
            self.assertIn("system/system/etc/oplus-teesim-keybox.xml 0 0 0600", fs_cfg)
            self.assertIn("system/system/bin/oplus-teesim-daemon 0 0 0755", fs_cfg)

            daemon_sh = ctx.port_images / "system" / "system" / "bin" / "oplus-teesim-daemon"
            self.assertTrue(daemon_sh.is_file())
            sh_check = subprocess.run(
                ["sh", "-n", str(daemon_sh)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

            # Runtime plat_file_contexts replaced su_exec -> oplus_teesim_daemon_exec
            plat_fc_text = plat_fc.read_text(encoding="utf-8")
            self.assertIn("/system/bin/oplus-teesim-daemon u:object_r:oplus_teesim_daemon_exec:s0", plat_fc_text)
            self.assertNotIn("u:object_r:su_exec:s0", plat_fc_text)

            plat_cil_after_1 = plat_cil.read_text(encoding="utf-8")
            sys_ext_cil_after_1 = sys_ext_cil.read_text(encoding="utf-8")
            self.assertIn("(type oplus_teesim_daemon)", plat_cil_after_1)
            self.assertIn("oplus_public_data_file", sys_ext_cil_after_1)

            # Second run must be completely idempotent on CIL files
            self.assertTrue(stage_teesimulator(ctx))
            self.assertEqual(plat_cil.read_text(encoding="utf-8"), plat_cil_after_1)
            self.assertEqual(sys_ext_cil.read_text(encoding="utf-8"), sys_ext_cil_after_1)
            self.assertEqual(plat_cil.read_text(encoding="utf-8").count("(type oplus_teesim_daemon)"), 1)
            self.assertEqual(sys_ext_cil.read_text(encoding="utf-8").count("oplus_public_data_file"), 1)

            # Backfill test: partial legacy CIL with marker gets missing rules once
            partial_cil = root / "partial_plat.cil"
            partial_cil.write_text("(type oplus_teesim_daemon)\n", encoding="utf-8")
            append_teesim_plat_cil(partial_cil)
            once = partial_cil.read_text(encoding="utf-8")
            for rule in TEESIM_PLAT_CIL_BACKFILL_RULES:
                self.assertIn(rule, once)
            append_teesim_plat_cil(partial_cil)
            self.assertEqual(partial_cil.read_text(encoding="utf-8"), once)

            # Direct system_ext CIL idempotency
            append_teesim_system_ext_cil(sys_ext_cil)
            self.assertEqual(sys_ext_cil.read_text(encoding="utf-8"), sys_ext_cil_after_1)


if __name__ == "__main__":
    unittest.main()
