"""Unit tests for I/O pipeline stages: fetch, extract, pack, and upload."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from porter.config import PortConfig
from porter.context import PortContext
from porter.github import sha256_file
from porter.stages import Stage, discover_stages
from porter.stages import extract as extract_stage
from porter.stages import fetch as fetch_stage
from porter.stages import pack as pack_stage
from porter.stages import upload as upload_stage


def _make_valid_zip(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in (entries or {"placeholder.txt": b"ok"}).items():
            zf.writestr(name, data)
    return path


def _make_fake_erofs_bytes() -> bytes:
    buf = bytearray(2048)
    buf[1024:1028] = b"\xe2\xe1\xf5\xe0"
    return bytes(buf)


def _make_fake_sparse_bytes() -> bytes:
    buf = bytearray(2048)
    buf[0:4] = b"\x3a\xff\x26\xed"
    return bytes(buf)


class TestStageProtocolDiscovery(unittest.TestCase):
    def test_io_stages_implement_protocol(self) -> None:
        for mod, expected_name in (
            (fetch_stage, "fetch"),
            (extract_stage, "extract"),
            (pack_stage, "pack"),
            (upload_stage, "upload"),
        ):
            self.assertIsInstance(mod.STAGE, Stage)
            self.assertEqual(mod.STAGE.name, expected_name)
            self.assertTrue(mod.STAGE.description)

        discovered = dict(discover_stages())
        for name in ("fetch", "extract", "pack", "upload"):
            self.assertIsNotNone(discovered[name])


class TestFetchStage(unittest.TestCase):
    def test_fetch_local_files_directly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_zip = _make_valid_zip(root / "local_base.zip")
            port_zip = _make_valid_zip(root / "local_port.zip")
            second_zip = _make_valid_zip(root / "local_second.zip")

            cfg = PortConfig(
                base_rom_url=str(base_zip),
                port_rom_url=str(port_zip),
                second_port_rom_url=str(second_zip),
            )
            ctx = PortContext.from_work_dir(root, config=cfg)

            fetch_stage.STAGE.run(ctx)

            self.assertEqual(ctx.extra["base_zip"], base_zip.resolve())
            self.assertEqual(ctx.extra["port_zip"], port_zip.resolve())
            self.assertEqual(ctx.extra["second_zip"], second_zip.resolve())

    def test_fetch_url_resolution_and_aria2c_download(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(
                base_rom_url="RMX3300",
                port_rom_url="https://example.invalid/port.zip",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)

            def fake_run_cmd(cmd, **kwargs):
                # aria2c writes -d <dir> -o <name>
                str_cmd = [str(c) for c in cmd]
                d_idx = str_cmd.index("-d")
                o_idx = str_cmd.index("-o")
                out_file = Path(str_cmd[d_idx + 1]) / str_cmd[o_idx + 1]
                _make_valid_zip(out_file)
                return subprocess.CompletedProcess(str_cmd, 0)

            with (
                mock.patch.object(
                    fetch_stage.rom_resolver,
                    "fetch_rom_url",
                    return_value="https://example.invalid/resolved_base.zip",
                ) as mock_resolve,
                mock.patch.object(
                    fetch_stage,
                    "_find_downloader",
                    side_effect=lambda _ctx, name: Path("/usr/bin/aria2c") if name == "aria2c" else None,
                ),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd) as mock_run,
            ):
                fetch_stage.STAGE.run(ctx)

            mock_resolve.assert_called_once_with("RMX3300")
            self.assertEqual(mock_run.call_count, 2)
            self.assertEqual(ctx.extra["base_zip"], ctx.build_dir / "inputs" / "base.zip")
            self.assertEqual(ctx.extra["port_zip"], ctx.build_dir / "inputs" / "port.zip")
            self.assertIsNone(ctx.extra["second_zip"])
            self.assertTrue(ctx.extra["base_zip"].is_file())
            self.assertTrue(ctx.extra["port_zip"].is_file())

    def test_fetch_fallback_to_download_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_zip = _make_valid_zip(root / "base.zip")
            cfg = PortConfig(
                base_rom_url=str(base_zip),
                port_rom_url="https://example.invalid/port.zip",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)

            def fake_download(url, dest, *, verify_zip_archive=False, **kwargs):
                return _make_valid_zip(Path(dest))

            with (
                mock.patch.object(fetch_stage, "_find_downloader", return_value=None),
                mock.patch.object(fetch_stage, "download_file", side_effect=fake_download) as mock_dl,
            ):
                fetch_stage.STAGE.run(ctx)

            mock_dl.assert_called_once()
            self.assertEqual(ctx.extra["port_zip"], ctx.build_dir / "inputs" / "port.zip")

    def test_fetch_requires_base_and_port_urls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, config=PortConfig())
            with self.assertRaises(ValueError):
                fetch_stage.STAGE.run(ctx)


class TestExtractStage(unittest.TestCase):
    def test_detect_rom_metadata_and_gt2pro_super_size(self) -> None:
        for dev_code in ("RE547F", "RED8ACL1", "RMX3300", "RMX3301"):
            self.assertEqual(
                extract_stage.resolve_super_size(dev_code),
                extract_stage.GT2PRO_SUPER_SIZE,
            )
        self.assertEqual(extract_stage.GT2PRO_SUPER_SIZE, 11274289152)
        self.assertEqual(extract_stage.resolve_super_size("UNKNOWN_DEV"), 0)

        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()

            (ctx.base_images / "vendor").mkdir(parents=True, exist_ok=True)
            (ctx.base_images / "vendor" / "build.prop").write_text(
                "ro.product.vendor.device=RE547F\n"
                "ro.product.vendor.model=RMX3300\n"
                "ro.vendor.build.version.release=15\n"
                "ro.vendor.build.version.sdk=35\n",
                encoding="utf-8",
            )
            (ctx.port_images / "system" / "system").mkdir(parents=True, exist_ok=True)
            (ctx.port_images / "system" / "system" / "build.prop").write_text(
                "ro.product.system.device=OP5D0DL1\n"
                "ro.system.build.version.sdk=37\n"
                "ro.system.build.version.release=17\n"
                "ro.build.version.oplusrom.display=ColorOS17.0\n"
                "ro.product.cpu.abilist32=\n",
                encoding="utf-8",
            )
            (ctx.port_images / "my_region").mkdir(parents=True, exist_ok=True)
            (ctx.port_images / "my_region" / "build.prop").write_text(
                "ro.vendor.oplus.regionmark=IN\n",
                encoding="utf-8",
            )

            extract_stage.detect_rom_metadata(ctx)

            self.assertEqual(ctx.base_device, "RE547F")
            self.assertEqual(ctx.base_product_device, "RMX3300")
            self.assertEqual(ctx.base_android_sdk, 35)
            self.assertEqual(ctx.port_device, "OP5D0DL1")
            self.assertEqual(ctx.port_android_sdk, 37)
            self.assertEqual(ctx.port_android_version, "17")
            self.assertEqual(ctx.port_os_version, "ColorOS17.0")
            self.assertEqual(ctx.regionmark, "IN")
            self.assertTrue(ctx.is_64bit_only)
            self.assertEqual(ctx.super_size, 11274289152)

    def test_detect_rom_metadata_prefers_manifest_over_ossi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.ensure_dirs()
            (ctx.base_images / "vendor").mkdir(parents=True, exist_ok=True)
            (ctx.base_images / "vendor" / "build.prop").write_text(
                "ro.product.vendor.device=ossi\n"
                "ro.product.vendor.model=ossi\n"
                "ro.vendor.build.version.release=11\n"
                "ro.vendor.build.version.sdk=30\n",
                encoding="utf-8",
            )
            (ctx.base_images / "my_manifest").mkdir(parents=True, exist_ok=True)
            (ctx.base_images / "my_manifest" / "build.prop").write_text(
                "ro.product.device=RE547F\n"
                "ro.product.model=RMX3300\n",
                encoding="utf-8",
            )
            (ctx.base_images / "system" / "system").mkdir(parents=True, exist_ok=True)
            (ctx.base_images / "system" / "system" / "build.prop").write_text(
                "ro.build.version.release=15\n"
                "ro.system.build.version.sdk=35\n",
                encoding="utf-8",
            )

            extract_stage.detect_rom_metadata(ctx)

            self.assertEqual(ctx.base_device, "RE547F")
            self.assertEqual(ctx.base_product_device, "RMX3300")
            self.assertEqual(ctx.base_android_version, "15")
            self.assertEqual(ctx.base_android_sdk, 35)
            self.assertEqual(ctx.super_size, 11274289152)

    def test_extract_stage_merges_donor_second_and_base_partitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            erofs_blob = _make_fake_erofs_bytes()
            sparse_blob = _make_fake_sparse_bytes()

            base_zip = _make_valid_zip(
                root / "base.zip",
                {"vendor.img": erofs_blob, "odm.img": sparse_blob},
            )
            port_zip = _make_valid_zip(
                root / "port.zip",
                {"payload.bin": b"fake-payload"},
            )
            second_zip = _make_valid_zip(
                root / "second.zip",
                {"my_stock.img": erofs_blob},
            )

            cfg = PortConfig(port_parts=["my_stock"])
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.extra["base_zip"] = base_zip
            ctx.extra["port_zip"] = port_zip
            ctx.extra["second_zip"] = second_zip

            def fake_resolve_tool(name: str) -> Path:
                return Path(f"/fake/bin/{name}")

            def fake_run_cmd(cmd, **kwargs):
                str_cmd = [str(c) for c in cmd]
                tool = Path(str_cmd[0]).name
                if tool == "payload-extract" and str_cmd[1] == "list":
                    return subprocess.CompletedProcess(str_cmd, 0, stdout="system 1024\nproduct 1024\n")
                if tool == "payload-extract" and str_cmd[1] == "extract":
                    out_dir = Path(str_cmd[str_cmd.index("-o") + 1])
                    (out_dir / "system.img").write_bytes(erofs_blob)
                    (out_dir / "product.img").write_bytes(erofs_blob)
                    return subprocess.CompletedProcess(str_cmd, 0)
                if tool == "simg2img":
                    Path(str_cmd[2]).write_bytes(erofs_blob)
                    return subprocess.CompletedProcess(str_cmd, 0)
                if tool == "extract.erofs":
                    img = Path(str_cmd[str_cmd.index("-i") + 1])
                    out_dir = Path(str_cmd[str_cmd.index("-o") + 1])
                    part = img.stem
                    part_dir = out_dir / part
                    part_dir.mkdir(parents=True, exist_ok=True)
                    if part == "vendor":
                        (part_dir / "build.prop").write_text(
                            "ro.product.vendor.device=RED8ACL1\n", encoding="utf-8"
                        )
                    elif part == "system":
                        (part_dir / "build.prop").write_text(
                            "ro.system.build.version.sdk=37\n"
                            "ro.system.build.version.release=17\n"
                            "ro.product.cpu.abilist32=armeabi-v7a\n",
                            encoding="utf-8",
                        )
                    elif part == "my_stock":
                        (part_dir / "marker.txt").write_text("from-second", encoding="utf-8")
                    (out_dir / "config").mkdir(parents=True, exist_ok=True)
                    (out_dir / "config" / f"{part}_fs_config").write_text("/ 0 0 0755\n", encoding="utf-8")
                    (out_dir / "config" / f"{part}_file_contexts").write_text("/ u:object_r:system_file:s0\n", encoding="utf-8")
                    return subprocess.CompletedProcess(str_cmd, 0)
                raise AssertionError(f"Unexpected command: {str_cmd}")

            with (
                mock.patch.object(ctx, "resolve_tool", side_effect=fake_resolve_tool),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd),
            ):
                extract_stage.STAGE.run(ctx)

            self.assertTrue((ctx.port_images / "system").is_dir())
            self.assertTrue((ctx.port_images / "product").is_dir())
            self.assertTrue((ctx.port_images / "vendor").is_dir())
            self.assertTrue((ctx.port_images / "odm").is_dir())
            self.assertEqual(
                (ctx.port_images / "my_stock" / "marker.txt").read_text(encoding="utf-8"),
                "from-second",
            )
            self.assertEqual(ctx.base_device, "RED8ACL1")
            self.assertEqual(ctx.port_android_sdk, 37)
            self.assertFalse(ctx.is_64bit_only)
            self.assertEqual(ctx.super_size, 11274289152)


class TestPackStage(unittest.TestCase):
    def _seed_partitions(self, ctx: PortContext) -> None:
        ctx.ensure_dirs()
        for part in ("system", "vendor"):
            pdir = ctx.port_images / part
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "hello.txt").write_text(f"hello-{part}", encoding="utf-8")
        (ctx.base_images / "boot.img").write_bytes(b"BOOTIMG" * 16)
        (ctx.base_images / "dtbo.img").write_bytes(b"DTBOIMG" * 16)

    def test_pack_ota_erofs_and_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(
                pack_method="ota",
                ota_pre_device="RED8ACL1",
                erofs_compression="lz4hc,12",
                payload_compression="fast-xz",
                pack_jobs="2",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.super_size = 11274289152
            self._seed_partitions(ctx)

            (root / "otatools" / "key").mkdir(parents=True, exist_ok=True)
            (root / "otatools" / "key" / "testkey.pk8").write_bytes(b"PK8")
            (root / "otatools" / "key" / "testkey.x509.pem").write_bytes(b"CERT")
            (root / "otatools" / "framework").mkdir(parents=True, exist_ok=True)
            (root / "otatools" / "framework" / "signapk.jar").write_bytes(b"JAR")

            erofs_cmds: list[list[str]] = []
            rust_cmds: list[tuple[str, tuple[str, ...]]] = []
            sign_cmds: list[list[str]] = []

            def fake_resolve_tool(name: str) -> Path:
                return Path(f"/fake/bin/{name}")

            def fake_run_cmd(cmd, **kwargs):
                str_cmd = [str(c) for c in cmd]
                if Path(str_cmd[0]).name == "mkfs.erofs":
                    erofs_cmds.append(str_cmd)
                    tmp_img = Path(str_cmd[-2])
                    tmp_img.write_bytes(b"EROFS" * 32)
                    return subprocess.CompletedProcess(str_cmd, 0)
                if Path(str_cmd[0]).name == "java" and "-jar" in str_cmd:
                    sign_cmds.append(str_cmd)
                    unsigned_src = Path(str_cmd[-2])
                    signed_dst = Path(str_cmd[-1])
                    signed_dst.write_bytes(unsigned_src.read_bytes())
                    return subprocess.CompletedProcess(str_cmd, 0)
                raise AssertionError(f"Unexpected cmd: {str_cmd}")

            def fake_run_rust(subcmd: str, *args, **kwargs):
                str_args = tuple(str(a) for a in args)
                rust_cmds.append((subcmd, str_args))
                if subcmd == "rom-fs-patcher":
                    raise FileNotFoundError("simulate python fs_patch fallback")
                ota_zip = Path(str_args[str_args.index("--ota-zip") + 1])
                meta_file = Path(str_args[str_args.index("--metadata-file") + 1])
                dyn_file = Path(str_args[str_args.index("--dynamic-partitions-info") + 1])
                self.assertIn("pre-device=RED8ACL1", meta_file.read_text(encoding="utf-8"))
                dyn_text = dyn_file.read_text(encoding="utf-8")
                self.assertIn("super_partition_size=11274289152", dyn_text)
                self.assertIn("super_qti_dynamic_partitions_group_size=11273240576", dyn_text)
                self.assertIn("virtual_ab_compression=true", dyn_text)
                _make_valid_zip(ota_zip, {"payload.bin": b"CrAU-fake"})
                return subprocess.CompletedProcess([subcmd, *str_args], 0)

            with (
                mock.patch.object(ctx, "resolve_tool", side_effect=fake_resolve_tool),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(ctx, "run_rust_tool", side_effect=fake_run_rust),
                mock.patch.object(pack_stage.shutil, "which", return_value="/usr/bin/java"),
            ):
                pack_stage.STAGE.run(ctx)

            self.assertEqual(len(erofs_cmds), 2)
            for cmd in erofs_cmds:
                self.assertIn("-zlz4hc,12", cmd)
                self.assertTrue(any(arg.startswith("--workers=") for arg in cmd))

            payload_cmds = [c for c in rust_cmds if c[0] == "payload-gen"]
            self.assertEqual(len(payload_cmds), 1)
            _, rargs = payload_cmds[0]
            self.assertIn("fast-xz", rargs)
            self.assertIn("--private-key", rargs)
            self.assertEqual(len(sign_cmds), 1)
            self.assertIn("-w", sign_cmds[0])

            pkgs = ctx.extra["output_packages"]
            self.assertEqual(len(pkgs), 2)
            self.assertTrue(pkgs[0].is_file())
            self.assertEqual(pkgs[1].name, "dsu.zip")
            self.assertTrue(pkgs[1].is_file())

            sums = (ctx.out_dir / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(
                sums,
                [f"{sha256_file(p)}  {p.name}" for p in pkgs],
            )

    def test_pack_fastboot_ext4_bundles_flash_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flash_dir = root / "bin" / "flash"
            flash_dir.mkdir(parents=True, exist_ok=True)
            (flash_dir / "mac_linux_flash_script.sh").write_text(
                "echo device_code\n", encoding="utf-8"
            )
            (flash_dir / "windows_flash_script.bat").write_text(
                "set expected=device_code\n", encoding="utf-8"
            )
            (flash_dir / "update-binary").write_text("#!/sbin/sh\n", encoding="utf-8")

            cfg = PortConfig(
                pack_method="fastboot",
                repack_with_ext4=True,
                pack_jobs="1",
            )
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.base_product_device = "RMX3300"
            ctx.super_size = 11274289152
            self._seed_partitions(ctx)

            seen_tools: list[str] = []
            lpmake_cmd: list[str] = []

            def fake_resolve_tool(name: str) -> Path:
                return Path(f"/fake/bin/{name}")

            def fake_run_cmd(cmd, **kwargs):
                str_cmd = [str(c) for c in cmd]
                tool = Path(str_cmd[0]).name
                seen_tools.append(tool)
                if tool == "mke2fs":
                    Path(str_cmd[-2]).write_bytes(b"EXT4" * 64)
                elif tool == "e2fsdroid":
                    pass
                elif tool == "lpmake":
                    lpmake_cmd.extend(str_cmd)
                    Path(str_cmd[str_cmd.index("--output") + 1]).write_bytes(b"SUPER" * 64)
                elif tool == "zstd":
                    Path(str_cmd[str_cmd.index("-o") + 1]).write_bytes(b"ZSTD" * 32)
                elif tool == "coloros-tools" and len(str_cmd) >= 3 and str_cmd[1] == "rom-fs-patcher":
                    pass
                else:
                    raise AssertionError(f"Unexpected tool: {str_cmd}")
                return subprocess.CompletedProcess(str_cmd, 0)

            with (
                mock.patch.object(ctx, "resolve_tool", side_effect=fake_resolve_tool),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd),
            ):
                pack_stage.STAGE.run(ctx)

            self.assertIn("mke2fs", seen_tools)
            self.assertIn("e2fsdroid", seen_tools)
            self.assertIn("lpmake", seen_tools)
            self.assertIn("zstd", seen_tools)
            self.assertIn("super:11274289152", lpmake_cmd)

            pkg = ctx.extra["output_packages"][0]
            with zipfile.ZipFile(pkg, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("super.zst", names)
                self.assertIn("mac_linux_flash_script.sh", names)
                self.assertIn("windows_flash_script.bat", names)
                self.assertIn("META-INF/com/google/android/update-binary", names)
                self.assertIn("boot_official.img", names)
                self.assertIn("firmware-update/dtbo.img", names)
                sh_content = zf.read("mac_linux_flash_script.sh").decode("utf-8")
                self.assertIn("RMX3300", sh_content)
                self.assertNotIn("device_code", sh_content)

            self.assertTrue((ctx.out_dir / "SHA256SUMS").is_file())

    def test_pack_syncs_missing_fs_config_and_file_contexts_before_erofs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ctx = PortContext.from_work_dir(root, config=PortConfig(pack_method="ota", pack_jobs="1"))
            ctx.ensure_dirs()
            bruce_xml = ctx.port_images / "my_product" / "etc" / "extension" / "com.oplus.android-features-ext-bruce.xml"
            bruce_xml.parent.mkdir(parents=True, exist_ok=True)
            bruce_xml.write_text("<permissions/>\n", encoding="utf-8")

            fs_cfg, file_ctx = pack_stage._ensure_fs_configs(ctx.port_images, "my_product")
            self.assertNotIn("com.oplus.android-features-ext-bruce.xml", fs_cfg.read_text(encoding="utf-8"))

            with mock.patch.object(ctx, "run_rust_tool", side_effect=FileNotFoundError("no rust bin")):
                pack_stage._sync_partition_fs_metadata(ctx, ctx.port_images / "my_product", fs_cfg, file_ctx)

            self.assertIn(
                "my_product/etc/extension/com.oplus.android-features-ext-bruce.xml 0 0 0644",
                fs_cfg.read_text(encoding="utf-8"),
            )
            self.assertIn(
                r"/my_product/etc/extension/com\.oplus\.android-features-ext-bruce\.xml",
                file_ctx.read_text(encoding="utf-8"),
            )

    def test_pack_dsu_zip_includes_only_expected_partitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(pack_method="ota", pack_dsu=True, pack_jobs="1")
            ctx = PortContext.from_work_dir(root, config=cfg)
            ctx.ensure_dirs()

            included = (
                "system",
                "system_ext",
                "product",
                "vendor",
                "odm",
                "my_product",
                "my_stock",
                "my_manifest",
            )
            excluded = ("vendor_dlkm", "boot", "dtbo", "vbmeta", "super")
            for part in (*included, *excluded):
                (ctx.port_images / f"{part}.img").write_bytes(f"IMG-{part}".encode("utf-8"))

            dsu_zip = pack_stage._pack_dsu_zip(ctx, [*included, "vendor_dlkm"])
            self.assertIsNotNone(dsu_zip)
            assert dsu_zip is not None
            self.assertEqual(dsu_zip.name, "dsu.zip")
            with zipfile.ZipFile(dsu_zip, "r") as zf:
                names = set(zf.namelist())
            self.assertEqual(names, {f"{p}.img" for p in included})

    def test_pack_dsu_disabled_skips_dsu_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(pack_method="ota", pack_dsu=False, pack_jobs="1")
            ctx = PortContext.from_work_dir(root, config=cfg)
            self._seed_partitions(ctx)

            def fake_resolve_tool(name: str) -> Path:
                return Path(f"/fake/bin/{name}")

            def fake_run_cmd(cmd, **kwargs):
                str_cmd = [str(c) for c in cmd]
                if Path(str_cmd[0]).name == "mkfs.erofs":
                    Path(str_cmd[-2]).write_bytes(b"EROFS" * 16)
                    return subprocess.CompletedProcess(str_cmd, 0)
                if Path(str_cmd[0]).name == "java":
                    Path(str_cmd[-1]).write_bytes(Path(str_cmd[-2]).read_bytes())
                    return subprocess.CompletedProcess(str_cmd, 0)
                raise AssertionError(f"Unexpected cmd: {str_cmd}")

            def fake_run_rust(subcmd: str, *args, **kwargs):
                str_args = tuple(str(a) for a in args)
                if subcmd == "rom-fs-patcher":
                    raise FileNotFoundError("fallback")
                ota_zip = Path(str_args[str_args.index("--ota-zip") + 1])
                _make_valid_zip(ota_zip, {"payload.bin": b"CrAU-fake"})
                return subprocess.CompletedProcess([subcmd, *str_args], 0)

            with (
                mock.patch.object(ctx, "resolve_tool", side_effect=fake_resolve_tool),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(ctx, "run_rust_tool", side_effect=fake_run_rust),
            ):
                pack_stage.STAGE.run(ctx)

            self.assertFalse((ctx.out_dir / "dsu.zip").exists())
            self.assertEqual(len(ctx.extra["output_packages"]), 1)


    def test_pack_method_dsu_builds_only_dsu_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = PortConfig(pack_method="dsu", pack_dsu=True, pack_jobs="1")
            ctx = PortContext.from_work_dir(root, config=cfg)
            self._seed_partitions(ctx)
            dlkm_dir = ctx.port_images / "vendor_dlkm"
            dlkm_dir.mkdir(parents=True, exist_ok=True)
            (dlkm_dir / "hello.txt").write_text("dlkm", encoding="utf-8")

            packed_imgs: list[str] = []

            def fake_resolve_tool(name: str) -> Path:
                return Path(f"/fake/bin/{name}")

            def fake_run_cmd(cmd, **kwargs):
                str_cmd = [str(c) for c in cmd]
                if Path(str_cmd[0]).name == "mkfs.erofs":
                    img_path = Path(str_cmd[-2])
                    packed_imgs.append(img_path.name)
                    img_path.write_bytes(b"EROFS" * 16)
                    return subprocess.CompletedProcess(str_cmd, 0)
                raise AssertionError(f"Unexpected cmd: {str_cmd}")

            def fake_run_rust(subcmd: str, *args, **kwargs):
                if subcmd == "rom-fs-patcher":
                    raise FileNotFoundError("fallback")
                raise AssertionError(f"Unexpected rust tool call: {subcmd} {args}")

            with (
                mock.patch.object(ctx, "resolve_tool", side_effect=fake_resolve_tool),
                mock.patch.object(ctx, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(ctx, "run_rust_tool", side_effect=fake_run_rust),
            ):
                pack_stage.STAGE.run(ctx)

            self.assertFalse((ctx.port_images / "vendor_dlkm.img").exists())
            self.assertEqual(ctx.extra["output_packages"], [ctx.out_dir / "dsu.zip"])
            with zipfile.ZipFile(ctx.out_dir / "dsu.zip", "r") as zf:
                self.assertEqual(set(zf.namelist()), {"system.img", "vendor.img"})
            sums = (ctx.out_dir / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(sums), 1)
            self.assertTrue(sums[0].endswith("  dsu.zip"))


class TestUploadStage(unittest.TestCase):
    def test_upload_skips_when_api_key_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, config=PortConfig(pixeldrain_api_key=""))
            ctx.ensure_dirs()
            _make_valid_zip(ctx.out_dir / "ota.zip")

            with mock.patch.object(upload_stage.upload_pixeldrain, "upload_file") as mock_up:
                upload_stage.STAGE.run(ctx)

            mock_up.assert_not_called()
            self.assertEqual(ctx.extra["uploaded_urls"], {})

    def test_upload_streams_zips_and_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td, config=PortConfig(pixeldrain_api_key="secret-key"))
            ctx.ensure_dirs()
            zip_file = _make_valid_zip(ctx.out_dir / "ota_full.zip")
            sums_file = ctx.out_dir / "SHA256SUMS"
            sums_file.write_text(f"{sha256_file(zip_file)}  {zip_file.name}\n", encoding="utf-8")

            uploaded_calls: list[tuple[str, str]] = []

            def fake_upload(path, api_key, session):
                p = Path(path)
                uploaded_calls.append((p.name, api_key))
                return f"https://pixeldrain.com/u/{p.stem}"

            with mock.patch.object(
                upload_stage.upload_pixeldrain, "upload_file", side_effect=fake_upload
            ):
                upload_stage.STAGE.run(ctx)

            self.assertEqual(
                uploaded_calls,
                [("ota_full.zip", "secret-key"), ("SHA256SUMS", "secret-key")],
            )
            self.assertEqual(
                ctx.extra["uploaded_urls"],
                {
                    "ota_full.zip": "https://pixeldrain.com/u/ota_full",
                    "SHA256SUMS": "https://pixeldrain.com/u/SHA256SUMS",
                },
            )


if __name__ == "__main__":
    unittest.main()
