"""Unit tests for debloat, patch_system, and patch_apps stages."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from porter.config import PortConfig
from porter.context import PortContext
from porter.stages import Stage, discover_stages
from porter.stages import debloat as debloat_stage
from porter.stages import patch_apps as patch_apps_stage
from porter.stages import patch_system as patch_system_stage

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_dummy_apk(path: Path, extra_bytes: int = 0) -> Path:
    """Create a minimal valid APK (ZIP with AndroidManifest.xml)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest-placeholder")
        if extra_bytes > 0:
            zf.writestr("assets/pad.bin", b"A" * extra_bytes)
    return path


class TestStageProtocolDiscovery(unittest.TestCase):
    def test_stages_export_protocol_objects(self) -> None:
        self.assertIsInstance(debloat_stage.STAGE, Stage)
        self.assertEqual(debloat_stage.STAGE.name, "debloat")
        self.assertIsInstance(patch_system_stage.STAGE, Stage)
        self.assertEqual(patch_system_stage.STAGE.name, "patch_system")
        self.assertIsInstance(patch_apps_stage.STAGE, Stage)
        self.assertEqual(patch_apps_stage.STAGE.name, "patch_apps")

        discovered = dict(discover_stages())
        self.assertIsNotNone(discovered["debloat"])
        self.assertIsNotNone(discovered["patch_system"])
        self.assertIsNotNone(discovered["patch_apps"])


class TestConvert64BitOnly(unittest.TestCase):
    def test_converts_props_and_disables_32bit_omx(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images

            # Donor has no app_process32 or init.zygote64_32.rc -> 64-bit-only
            (img / "system" / "system" / "bin").mkdir(parents=True)
            (img / "vendor" / "bin" / "hw").mkdir(parents=True)
            (img / "vendor" / "etc" / "init").mkdir(parents=True)
            (img / "vendor" / "etc" / "vintf").mkdir(parents=True)
            (img / "odm" / "etc").mkdir(parents=True)

            vendor_prop = img / "vendor" / "build.prop"
            vendor_prop.write_text(
                "ro.vendor.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\n"
                "ro.vendor.product.cpu.abilist32=armeabi-v7a,armeabi\n"
                "ro.zygote=zygote64_32\n",
                encoding="utf-8",
            )
            odm_prop = img / "odm" / "etc" / "build.prop"
            odm_prop.write_text(
                "ro.odm.product.cpu.abilist=arm64-v8a,armeabi-v7a\n"
                "ro.odm.product.cpu.abilist32=armeabi-v7a\n",
                encoding="utf-8",
            )

            # 32-bit ELF media.omx binary
            omx_bin = img / "vendor" / "bin" / "hw" / "android.hardware.media.omx@1.0-service"
            omx_bin.write_bytes(b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 32)

            omx_rc = img / "vendor" / "etc" / "init" / "android.hardware.media.omx@1.0-service.rc"
            omx_rc.write_text(
                "service vendor.media.omx /vendor/bin/hw/android.hardware.media.omx@1.0-service\n"
                "    class main\n"
                "    user mediacodec\n",
                encoding="utf-8",
            )

            vintf_xml = img / "vendor" / "etc" / "vintf" / "manifest.xml"
            vintf_xml.write_text(
                "<manifest version=\"1.0\" type=\"device\">\n"
                "    <hal format=\"hidl\">\n"
                "        <name>android.hardware.media.omx</name>\n"
                "        <transport>hwbinder</transport>\n"
                "        <version>1.0</version>\n"
                "    </hal>\n"
                "    <hal format=\"hidl\">\n"
                "        <name>android.hardware.audio</name>\n"
                "    </hal>\n"
                "</manifest>\n",
                encoding="utf-8",
            )

            converted = patch_system_stage.convert_64bit_only(ctx)
            self.assertTrue(converted)
            self.assertTrue(ctx.is_64bit_only)

            v_text = vendor_prop.read_text(encoding="utf-8")
            self.assertIn("ro.vendor.product.cpu.abilist=arm64-v8a", v_text)
            self.assertIn("ro.vendor.product.cpu.abilist32=\n", v_text)
            self.assertIn("ro.zygote=zygote64", v_text)

            o_text = odm_prop.read_text(encoding="utf-8")
            self.assertIn("ro.odm.product.cpu.abilist=arm64-v8a", o_text)
            self.assertIn("ro.odm.product.cpu.abilist32=\n", o_text)

            rc_text = omx_rc.read_text(encoding="utf-8")
            self.assertIn("disabled", rc_text)

            xml_text = vintf_xml.read_text(encoding="utf-8")
            self.assertNotIn("android.hardware.media.omx", xml_text)
            self.assertIn("android.hardware.audio", xml_text)

    def test_skips_when_32bit_zygote_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images
            app32 = img / "system" / "system" / "bin" / "app_process32"
            app32.parent.mkdir(parents=True)
            app32.write_bytes(b"\x7fELF\x01")
            zrc = img / "system" / "system" / "etc" / "init" / "hw" / "init.zygote64_32.rc"
            zrc.parent.mkdir(parents=True)
            zrc.write_text("service zygote /system/bin/app_process64\n", encoding="utf-8")

            self.assertFalse(patch_system_stage.convert_64bit_only(ctx))
            self.assertFalse(ctx.is_64bit_only)


class TestCustOverlayRelocation(unittest.TestCase):
    def test_relocates_active_region_and_removes_all_cust_overlays(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, regionmark="EUEX")
            ctx.ensure_dirs()
            img = ctx.port_images

            eu_ov = img / "my_region" / "cust" / "EUEX" / "overlay"
            cn_ov = img / "my_region" / "cust" / "CN" / "overlay"
            eu_ov.mkdir(parents=True)
            cn_ov.mkdir(parents=True)
            (eu_ov / "RegionOverlay.apk").write_bytes(b"eu-apk")
            (cn_ov / "CnOnlyOverlay.apk").write_bytes(b"cn-apk")

            cleaned = patch_system_stage.relocate_cust_overlays(ctx)
            self.assertEqual(cleaned, 2)
            self.assertTrue((img / "my_region" / "overlay" / "RegionOverlay.apk").is_file())
            self.assertFalse((img / "my_region" / "overlay" / "CnOnlyOverlay.apk").exists())
            self.assertFalse(eu_ov.exists())
            self.assertFalse(cn_ov.exists())


class TestTuningAndUiDexoptAndLogd(unittest.TestCase):
    def test_tuning_scripts_syntax_and_content_and_ra_kb_patch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images
            (img / "system_ext" / "etc").mkdir(parents=True)
            (img / "vendor" / "bin").mkdir(parents=True)

            post_boot = img / "vendor" / "bin" / "init.kernel.post_boot-taro.sh"
            post_boot.write_text(
                "function configure_read_ahead_kb_values() {\n"
                "    if [ $MemTotal -gt 6291456 ]; then\n"
                "        ra_kb=1024\n"
                "    elif [ $MemTotal -gt 4194304 ]; then\n"
                "        ra_kb=512\n"
                "    else\n"
                "        ra_kb=256\n"
                "    fi\n"
                "}\n",
                encoding="utf-8",
            )

            patch_system_stage.stage_post_boot_tuning(ctx)

            tuning_sh = img / "system_ext" / "bin" / "coloros_port_tuning.sh"
            tuning_rc = img / "system_ext" / "etc" / "init" / "coloros_port_tuning.rc"
            self.assertTrue(tuning_sh.is_file())
            self.assertTrue(tuning_rc.is_file())

            # Validate POSIX sh syntax
            sh_check = subprocess.run(["sh", "-n", str(tuning_sh)], capture_output=True, text=True)
            self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

            sh_text = tuning_sh.read_text(encoding="utf-8")
            self.assertIn("sleep 5", sh_text)
            self.assertIn("cpu.uclamp.min", sh_text)
            self.assertIn("/dev/cpuctl/background/cpu.uclamp.max 40", sh_text)
            self.assertIn("/dev/cpuctl/dex2oat/cpu.uclamp.max 50", sh_text)
            self.assertIn("for q in /sys/block/dm-*/queue /sys/block/sd*/queue", sh_text)
            self.assertIn("debug.sf.oplus_display_trace.enable 0", sh_text)

            rc_text = tuning_rc.read_text(encoding="utf-8")
            self.assertIn("user root", rc_text)
            self.assertIn("seclabel u:r:su:s0", rc_text)
            self.assertIn("on property:sys.boot_completed=1", rc_text)
            self.assertIn("start coloros_port_tuning", rc_text)

            # Verify ra_kb patched
            pb_text = post_boot.read_text(encoding="utf-8")
            self.assertNotIn("ra_kb=256", pb_text)
            self.assertNotIn("ra_kb=512", pb_text)
            self.assertNotIn("ra_kb=1024", pb_text)
            self.assertEqual(pb_text.count("ra_kb=128"), 3)
            self.assertIn("# coloros_port_io_tuning", pb_text)

            # Verify fs_config and file_contexts registration
            fs_cfg = (img / "config" / "system_ext_fs_config").read_text(encoding="utf-8")
            fc_cfg = (img / "config" / "system_ext_file_contexts").read_text(encoding="utf-8")
            self.assertIn("system_ext/bin/coloros_port_tuning.sh 0 2000 0755", fs_cfg)
            self.assertIn("system_ext/etc/init/coloros_port_tuning.rc 0 0 0644", fs_cfg)
            self.assertIn(r"/system_ext/bin/coloros_port_tuning\.sh u:object_r:system_file:s0", fc_cfg)

    def test_ui_dexopt_scripts_and_seclabel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images
            (img / "system_ext" / "etc").mkdir(parents=True)

            patch_system_stage.stage_ui_boot_dexopt(ctx)

            ui_sh = img / "system_ext" / "bin" / "coloros_port_ui_dexopt.sh"
            ui_rc = img / "system_ext" / "etc" / "init" / "coloros_port_ui_dexopt.rc"
            self.assertTrue(ui_sh.is_file())
            self.assertTrue(ui_rc.is_file())

            sh_check = subprocess.run(["sh", "-n", str(ui_sh)], capture_output=True, text=True)
            self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

            sh_text = ui_sh.read_text(encoding="utf-8")
            for pkg in (
                "com.android.systemui",
                "com.android.launcher",
                "com.android.settings",
                "com.oplus.battery",
                "com.coloros.gallery3d",
                "com.oplus.aod",
                "com.oplus.wallpapers",
                "com.google.android.inputmethod.latin",
            ):
                self.assertIn(pkg, sh_text)
            self.assertIn("status=verify", sh_text)
            self.assertIn("status=run-from-apk", sh_text)
            self.assertIn("status=extract", sh_text)

            rc_text = ui_rc.read_text(encoding="utf-8")
            self.assertIn("user root", rc_text)
            self.assertIn("seclabel u:r:su:s0", rc_text)
            self.assertIn(
                "on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true",
                rc_text,
            )

            # Disabling cleans up both files
            ctx.config.ui_boot_dexopt = False
            patch_system_stage.stage_ui_boot_dexopt(ctx)
            self.assertFalse(ui_sh.exists())
            self.assertFalse(ui_rc.exists())

    def test_logd_lite_256k_and_perf_props(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = PortConfig(logd_lite=True, logd_size="256K")
            ctx = PortContext.from_work_dir(td, config=cfg)
            ctx.ensure_dirs()
            img = ctx.port_images

            (img / "my_product" / "etc" / "bruce").mkdir(parents=True)
            (img / "system" / "system").mkdir(parents=True)

            my_prod_prop = img / "my_product" / "build.prop"
            my_prod_prop.write_text(
                "dalvik.vm.dex2oat-threads=4\n"
                "debug.sf.oplus_display_trace.enable=1\n"
                "ro.logd.size=4M\n",
                encoding="utf-8",
            )
            sys_prop = img / "system" / "system" / "build.prop"
            sys_prop.write_text("dalvik.vm.usap_pool_enabled=false\n", encoding="utf-8")
            bruce_prop = img / "my_product" / "etc" / "bruce" / "build.prop"
            bruce_prop.write_text("ro.logd.size=2M\n", encoding="utf-8")

            # Force Python fallback so test doesn't depend on compiled Rust binary
            with mock.patch.object(ctx, "resolve_tool", side_effect=FileNotFoundError):
                patch_system_stage.apply_perf_and_compat_props(ctx)

            mp_text = my_prod_prop.read_text(encoding="utf-8")
            self.assertIn("dalvik.vm.dex2oat-threads=6", mp_text)
            self.assertIn("dalvik.vm.boot-dex2oat-threads=8", mp_text)
            self.assertIn("dalvik.vm.background-dex2oat-threads=4", mp_text)
            self.assertIn("debug.sf.oplus_display_trace.enable=0", mp_text)
            self.assertIn("debug.sf.predict_hwc_composition_strategy=1", mp_text)
            self.assertIn("ro.surface_flinger.use_content_detection_for_refresh_rate=true", mp_text)
            self.assertIn("ro.surface_flinger.game_default_frame_rate_override=120", mp_text)
            self.assertIn("ro.logd.size=256K", mp_text)

            self.assertIn("dalvik.vm.usap_pool_enabled=true", sys_prop.read_text(encoding="utf-8"))
            b_text = bruce_prop.read_text(encoding="utf-8")
            self.assertIn("ro.logd.size=256K", b_text)
            self.assertIn("ro.logd.size.stats=256K", b_text)
            self.assertIn("persist.logd.log.load.on=0", b_text)


class TestNonCnFstabDecryption(unittest.TestCase):
    def test_auto_decrypts_non_cn_and_preserves_cn(self) -> None:
        sample_fstab = (
            "/dev/block/by-name/userdata /data f2fs noatime,nosuid,nodev,"
            "fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0,"
            "metadata_encryption=aes-256-xts:wrappedkey_v0,quota wait\n"
        )
        with tempfile.TemporaryDirectory() as td:
            # 1. CN build with remove_data_encryption=False -> untouched
            ctx_cn = PortContext.from_work_dir(Path(td) / "cn", regionmark="CN")
            ctx_cn.ensure_dirs()
            fstab_cn = ctx_cn.port_images / "vendor" / "etc" / "fstab.qcom"
            fstab_cn.parent.mkdir(parents=True)
            fstab_cn.write_text(sample_fstab, encoding="utf-8")

            with mock.patch.object(ctx_cn, "resolve_tool", side_effect=FileNotFoundError):
                changed = patch_system_stage.disable_data_encryption_if_needed(ctx_cn)
            self.assertEqual(changed, 0)
            self.assertIn("fileencryption=", fstab_cn.read_text(encoding="utf-8"))

            # 2. Non-CN (EUEX) build -> auto-decrypted
            ctx_eu = PortContext.from_work_dir(Path(td) / "eu", regionmark="EUEX")
            ctx_eu.ensure_dirs()
            fstab_eu = ctx_eu.port_images / "vendor" / "etc" / "fstab.qcom"
            fstab_eu.parent.mkdir(parents=True)
            fstab_eu.write_text(sample_fstab, encoding="utf-8")

            with mock.patch.object(ctx_eu, "resolve_tool", side_effect=FileNotFoundError):
                changed_eu = patch_system_stage.disable_data_encryption_if_needed(ctx_eu)
            self.assertEqual(changed_eu, 1)
            eu_text = fstab_eu.read_text(encoding="utf-8")
            self.assertNotIn("fileencryption", eu_text)
            self.assertNotIn("metadata_encryption", eu_text)


class TestDebloatAndKernelSUAndKeyboard(unittest.TestCase):
    def test_kernelsu_staging_and_installer_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images
            (img / "system_ext" / "etc").mkdir(parents=True)

            cached_ksu = _make_dummy_apk(ctx.assets_dir / "preinstall" / "KernelSU.apk", extra_bytes=2048)
            sha = hashlib.sha256(cached_ksu.read_bytes()).hexdigest()
            ctx.config.ksu_manager_sha256 = sha

            staged = debloat_stage.stage_kernelsu(ctx)
            self.assertEqual(staged, img / "system_ext" / "etc" / "ksu_preset" / "KernelSU.apk")
            self.assertTrue(staged.is_file())

            ksu_sh = img / "system_ext" / "bin" / "coloros_port_ksu_install.sh"
            ksu_rc = img / "system_ext" / "etc" / "init" / "coloros_port_ksu_install.rc"
            self.assertTrue(ksu_sh.is_file())
            self.assertTrue(ksu_rc.is_file())

            sh_check = subprocess.run(["sh", "-n", str(ksu_sh)], capture_output=True, text=True)
            self.assertEqual(sh_check.returncode, 0, sh_check.stderr)

            rc_text = ksu_rc.read_text(encoding="utf-8")
            self.assertIn("user root", rc_text)
            self.assertIn("group root", rc_text)
            self.assertIn("seclabel u:r:su:s0", rc_text)
            self.assertIn(
                "on property:sys.boot_completed=1 && property:sys.user.0.ce_available=true",
                rc_text,
            )

            fs_cfg = (img / "config" / "system_ext_fs_config").read_text(encoding="utf-8")
            self.assertIn("system_ext/bin/coloros_port_ksu_install.sh 0 2000 0755", fs_cfg)
            self.assertIn("system_ext/etc/init/coloros_port_ksu_install.rc 0 0 0644", fs_cfg)
            self.assertIn("system_ext/etc/ksu_preset/KernelSU.apk 0 0 0644", fs_cfg)

    def test_keyboard_replaces_sogou_and_grants_gms_bt_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images
            (img / "product" / "app").mkdir(parents=True)
            (img / "system_ext" / "etc").mkdir(parents=True)
            sogou_dir = img / "my_product" / "app" / "SogouInput_U_Product"
            sogou_dir.mkdir(parents=True)
            (sogou_dir / "SogouInput_U_Product.apk").write_bytes(b"sogou")

            _make_dummy_apk(ctx.assets_dir / "preinstall" / "Gboard.apk", extra_bytes=2048)

            installed = debloat_stage.stage_keyboard(ctx)
            self.assertEqual(installed, img / "product" / "app" / "Gboard" / "Gboard.apk")
            self.assertTrue(installed.is_file())
            self.assertFalse(sogou_dir.exists())

            gms_xml = (
                img
                / "system_ext"
                / "etc"
                / "default-permissions"
                / "default-permissions-coloros-gms.xml"
            )
            self.assertTrue(gms_xml.is_file())
            xml_text = gms_xml.read_text(encoding="utf-8")
            self.assertIn('package="com.google.android.gms"', xml_text)
            self.assertIn("android.permission.BLUETOOTH_CONNECT", xml_text)


class TestOatPurgeAndPatchApps(unittest.TestCase):
    def test_purge_stale_oat_for_apk_and_shared_framework_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Standalone APK directory -> entire oat/ removed
            aod_dir = root / "Aod"
            aod_apk = _make_dummy_apk(aod_dir / "Aod.apk")
            aod_oat = aod_dir / "oat" / "arm64"
            aod_oat.mkdir(parents=True)
            (aod_oat / "Aod.odex").write_bytes(b"odex")
            (aod_oat / "Aod.vdex").write_bytes(b"vdex")
            (aod_oat / "Aod.art").write_bytes(b"art")

            removed_apk = patch_apps_stage.purge_stale_oat(aod_apk)
            self.assertEqual(removed_apk, 3)
            self.assertFalse((aod_dir / "oat").exists())

            # 2. Shared framework/ directory -> only services.* removed, other JAR oat kept
            fw_dir = root / "framework"
            svc_jar = _make_dummy_apk(fw_dir / "services.jar")
            fw_oat = fw_dir / "oat" / "arm64"
            fw_oat.mkdir(parents=True)
            (fw_oat / "services.odex").write_bytes(b"s-odex")
            (fw_oat / "services.vdex").write_bytes(b"s-vdex")
            (fw_oat / "services.art").write_bytes(b"s-art")
            (fw_oat / "framework.odex").write_bytes(b"f-odex")

            removed_jar = patch_apps_stage.purge_stale_oat(svc_jar)
            self.assertEqual(removed_jar, 3)
            self.assertFalse((fw_oat / "services.odex").exists())
            self.assertFalse((fw_oat / "services.vdex").exists())
            self.assertFalse((fw_oat / "services.art").exists())
            self.assertTrue((fw_oat / "framework.odex").is_file())

    def test_patch_apps_parallel_with_dex_patcher_purges_oat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            img = ctx.port_images

            svc_jar = _make_dummy_apk(img / "system" / "system" / "framework" / "services.jar")
            svc_oat = svc_jar.parent / "oat" / "arm64"
            svc_oat.mkdir(parents=True)
            (svc_oat / "services.odex").write_bytes(b"old-odex")

            aod_apk = _make_dummy_apk(img / "system_ext" / "priv-app" / "Aod" / "Aod.apk")
            aod_oat = aod_apk.parent / "oat" / "arm64"
            aod_oat.mkdir(parents=True)
            (aod_oat / "Aod.vdex").write_bytes(b"old-vdex")

            def fake_dex_patcher(_ctx: PortContext, args: list, out_path: Path) -> bool:
                _make_dummy_apk(out_path, extra_bytes=64)
                return True

            with mock.patch.object(patch_apps_stage, "_try_dex_patcher", side_effect=fake_dex_patcher):
                patch_apps_stage.STAGE.run(ctx)

            self.assertFalse((svc_oat / "services.odex").exists())
            self.assertFalse((aod_apk.parent / "oat").exists())


class TestOptionalPreinstallMirrorFallbacks(unittest.TestCase):
    def test_stage_via_warns_and_returns_none_when_all_mirrors_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            (ctx.port_images / "product").mkdir(parents=True)
            logs: list[tuple[str, str]] = []
            orig_log = ctx.log
            ctx.log = lambda msg, level="INFO": (logs.append((level, msg)), orig_log(msg, level=level))  # type: ignore[assignment]

            with mock.patch.object(debloat_stage, "_download_via_apkmirror", return_value=False), mock.patch.object(
                debloat_stage, "_download_from_mirrors", return_value=False
            ):
                result = debloat_stage.stage_via(ctx)

            self.assertIsNone(result)
            self.assertTrue(any(lvl == "WARN" and "Via Browser" in msg for lvl, msg in logs))
            self.assertFalse((ctx.port_images / "product" / "app" / "Via").exists())


class TestBootCompatAndBaseMerge(unittest.TestCase):
    def test_backfill_vndk_apex_copies_from_base(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            (ctx.port_images / "vendor").mkdir(parents=True)
            (ctx.port_images / "vendor" / "build.prop").write_text("ro.vndk.version=31\n", encoding="utf-8")
            (ctx.port_images / "system_ext" / "apex").mkdir(parents=True)
            base_apex = ctx.base_images / "system_ext" / "apex" / "com.android.vndk.v31.apex"
            base_apex.parent.mkdir(parents=True)
            base_apex.write_bytes(b"VNDK31")

            self.assertTrue(patch_system_stage.backfill_vndk_apex(ctx))
            port_apex = ctx.port_images / "system_ext" / "apex" / "com.android.vndk.v31.apex"
            self.assertTrue(port_apex.is_file())
            self.assertEqual(port_apex.read_bytes(), b"VNDK31")

    def test_merge_base_my_product_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, base_android_version="15", port_android_version="17")
            ctx.ensure_dirs()

            (ctx.base_images / "my_manifest").mkdir(parents=True)
            (ctx.base_images / "my_manifest" / "build.prop").write_text(
                "ro.oplus.version.my_manifest=RMX3300_11\n"
                "ro.product.device=RE547F\n"
                "ro.product.model=RMX3300\n"
                "ro.vendor.oplus.market.name=realme GT2 Pro\n",
                encoding="utf-8",
            )
            (ctx.port_images / "my_manifest").mkdir(parents=True)
            (ctx.port_images / "my_manifest" / "build.prop").write_text(
                "ro.oplus.version.my_manifest=PJF110_11\n"
                "ro.build.display.id=PJF110_17.0.0.1\n"
                "ro.product.device=OP5D0DL1\n"
                "ro.product.model=PJF110\n"
                "ro.vendor.oplus.market.name=Donor Phone\n",
                encoding="utf-8",
            )

            base_mp = ctx.base_images / "my_product"
            (base_mp / "vendor" / "etc").mkdir(parents=True)
            (base_mp / "vendor" / "etc" / "media_profiles.xml").write_text("<base/>\n", encoding="utf-8")
            (base_mp / "build.prop").write_text(
                "ro.oplus.image.my_product.type=RMX3300\n"
                "ro.sf.lcd_density=480\n",
                encoding="utf-8",
            )

            port_mp = ctx.port_images / "my_product"
            (port_mp / "etc" / "extension").mkdir(parents=True)
            (port_mp / "etc" / "extension" / "sys_game_manager_config.json").write_text("{}\n", encoding="utf-8")
            (port_mp / "build.prop").write_text(
                "ro.oplus.image.my_product.type=PJF110\n"
                "ro.vendor.mtk=1\n"
                "ro.oplus.mtk.foo=true\n"
                "ro.build.version.oplusrom=V17.0.0\n",
                encoding="utf-8",
            )

            with mock.patch.object(ctx, "resolve_tool", side_effect=FileNotFoundError):
                patch_system_stage.merge_base_my_product_and_manifest(ctx)

            mp_text = (port_mp / "build.prop").read_text(encoding="utf-8")
            bruce_text = (port_mp / "etc" / "bruce" / "build.prop").read_text(encoding="utf-8")
            self.assertIn("ro.oplus.image.my_product.type=RMX3300", mp_text)
            self.assertIn("import /mnt/vendor/my_product/etc/bruce/build.prop", mp_text)
            self.assertIn("#ro.vendor.mtk=1", bruce_text)
            self.assertIn("#ro.oplus.mtk.foo=true", bruce_text)
            self.assertIn("ro.build.version.oplusrom=V17.0.0", bruce_text)
            self.assertTrue((port_mp / "vendor" / "etc" / "media_profiles.xml").is_file())
            self.assertFalse((port_mp / "etc" / "extension" / "sys_game_manager_config.json").exists())
            manifest_text = (ctx.port_images / "my_manifest" / "build.prop").read_text(encoding="utf-8")
            self.assertIn("ro.build.display.id=RMX3300_17.0.0.1", manifest_text)
            self.assertIn("ro.vendor.oplus.market.name=realme GT2 Pro", manifest_text)

    def test_patch_legacy_vendor_sepolicy_and_contexts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, base_android_version="15", port_android_version="17")
            ctx.ensure_dirs()
            img = ctx.port_images

            plat_cil = img / "system" / "system" / "etc" / "selinux" / "plat_sepolicy.cil"
            plat_cil.parent.mkdir(parents=True)
            plat_cil.write_text("(class netlink_route_socket (read write nlmsg))\n", encoding="utf-8")

            vendor_cil = img / "vendor" / "etc" / "selinux" / "vendor_sepolicy.cil"
            vendor_cil.parent.mkdir(parents=True)
            vendor_cil.write_text("(type vendor_netmgrd)\n", encoding="utf-8")

            vfc = img / "config" / "vendor_file_contexts"
            vfc.write_text(
                "/vendor/overlay/FrameworksResTarget_Vendor.apk u:object_r:vendor_file:s0\n",
                encoding="utf-8",
            )

            patch_system_stage.patch_legacy_vendor_sepolicy_and_contexts(ctx)

            vcil_text = vendor_cil.read_text(encoding="utf-8")
            self.assertIn("(allow vendor_netmgrd self (netlink_route_socket (nlmsg)))", vcil_text)
            self.assertIn("(allowx vendor_netmgrd self (nlmsg netlink_route_socket ((range 0x10 0x7a))))", vcil_text)

            vfc_text = vfc.read_text(encoding="utf-8")
            self.assertIn(
                "/vendor/overlay/FrameworksResTarget_Vendor.apk u:object_r:vendor_overlay_file:s0",
                vfc_text,
            )
            self.assertIn("/vendor/overlay(/.*)? u:object_r:vendor_overlay_file:s0", vfc_text)
            self.assertIn("/dev/ion u:object_r:ion_device:s0", vfc_text)

    def test_patch_legacy_init_and_seccomp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, base_android_version="15", port_android_version="17")
            ctx.ensure_dirs()
            img = ctx.port_images

            init_rc = img / "system" / "system" / "etc" / "init" / "hw" / "init.rc"
            init_rc.parent.mkdir(parents=True)
            init_rc.write_text("    exec_start dump_storaged_appio\n", encoding="utf-8")

            qspm = img / "vendor" / "etc" / "seccomp_policy" / "qspm.policy"
            qspm.parent.mkdir(parents=True)
            qspm.write_text("renameat: 1\n", encoding="utf-8")

            atfwd = img / "vendor" / "etc" / "seccomp_policy" / "atfwd@2.0.policy"
            atfwd.write_text("read: 1\n", encoding="utf-8")

            patch_system_stage.patch_legacy_init_and_seccomp(ctx)

            self.assertIn("# Disabled for enforcing port builds: exec_start dump_storaged_appio", init_rc.read_text(encoding="utf-8"))
            self.assertIn("renameat2: 1", qspm.read_text(encoding="utf-8"))
            atfwd_text = atfwd.read_text(encoding="utf-8")
            self.assertIn("getid: 1", atfwd_text)
            self.assertIn("gettid: 1", atfwd_text)
            self.assertIn("setpriority: 1", atfwd_text)


if __name__ == "__main__":
    unittest.main()
