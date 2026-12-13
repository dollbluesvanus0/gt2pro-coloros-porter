"""Unit tests for porter core package (config, context, github, stages, CLI)."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from porter.config import DEFAULT_PORT_PARTS, PortConfig
from porter.context import PortContext
from porter.github import (
    download_file,
    download_release_asset,
    fetch_release,
    find_release_asset,
    sha256_file,
    verify_sha256,
    verify_zip,
)
from porter.stages import STAGE_ORDER, discover_stages, run_stages

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPortConfig(unittest.TestCase):
    def test_defaults_and_repo_port_toml(self) -> None:
        cfg = PortConfig.load(REPO_ROOT / "port.toml", env={})
        self.assertEqual(cfg.pack_method, "ota")
        self.assertEqual(cfg.ota_pre_device, "RED8ACL1")
        self.assertEqual(cfg.ota_engine, "auto")
        self.assertEqual(cfg.erofs_compression, "lz4hc,12")
        self.assertEqual(cfg.payload_compression, "fast-xz")
        self.assertFalse(cfg.repack_with_ext4)
        self.assertFalse(cfg.remove_data_encryption)
        self.assertEqual(cfg.pack_jobs, "auto")
        self.assertEqual(cfg.patch_jobs, "auto")
        self.assertEqual(cfg.kernel_release_tag, "latest")
        self.assertEqual(
            cfg.susfs_module_repo,
            "dollbluesvanus0/android_kernel_common_oneplus_sm8450",
        )
        self.assertEqual(cfg.rezygisk_repo, "PerformanC/ReZygisk")
        self.assertEqual(cfg.pif_repo, "osm0sis/PlayIntegrityFork")
        self.assertTrue(cfg.enable_play_integrity_preset)
        self.assertEqual(cfg.ksu_manager_run_id, "latest")
        self.assertTrue(cfg.install_via)
        self.assertTrue(cfg.install_play_store)
        self.assertTrue(cfg.install_kernelsu)
        self.assertTrue(cfg.install_keyboard)
        self.assertTrue(cfg.ui_boot_dexopt)
        self.assertTrue(cfg.logd_lite)
        self.assertEqual(cfg.logd_size, "256K")
        self.assertEqual(cfg.port_parts, list(DEFAULT_PORT_PARTS))

    def test_precedence_cli_over_env_over_toml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            toml_file = Path(td) / "port.toml"
            toml_file.write_text(
                '[pack]\npack_method = "fastboot"\nrepack_with_ext4 = true\n'
                'erofs_compression = "lz4hc,9"\n'
                '[rom]\nport_parts = ["system", "product"]\n',
                encoding="utf-8",
            )
            env = {
                "PORT_PACK_METHOD": "ota",
                "PORT_EROFS_COMPRESSION": "lz4",
                "PORT_INSTALL_VIA": "false",
                "PORT_PORT_PARTS": "system,my_product,my_stock",
                "PORT_LOGD_SIZE": "512K",
            }
            cli = {
                "pack_method": "fastboot",
                "erofs_compression": None,  # None must not override env
                "remove_data_encryption": True,
            }
            cfg = PortConfig.load(toml_file, env=env, cli_overrides=cli)
            self.assertEqual(cfg.pack_method, "fastboot")  # CLI won
            self.assertEqual(cfg.erofs_compression, "lz4")  # ENV won over TOML
            self.assertTrue(cfg.repack_with_ext4)  # TOML won over default
            self.assertTrue(cfg.remove_data_encryption)  # CLI won
            self.assertFalse(cfg.install_via)  # ENV bool parsed
            self.assertEqual(cfg.port_parts, ["system", "my_product", "my_stock"])
            self.assertEqual(cfg.logd_size, "512K")

    def test_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            PortConfig.load(env={"PORT_PACK_METHOD": "invalid"})
        with self.assertRaises(ValueError):
            PortConfig.load(env={"PORT_OTA_ENGINE": "magic"})
        with self.assertRaises(ValueError):
            PortConfig.load(env={"PORT_PACK_JOBS": "99"})


class TestPortContext(unittest.TestCase):
    def test_register_fs_entry_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            ctx.register_fs_entry(
                "system",
                "app/Via/Via.apk",
                "u:object_r:system_file:s0",
                uid=0,
                gid=0,
                mode="0644",
            )
            # Duplicate call with updated mode/context replaces in-place
            ctx.register_fs_entry(
                "system",
                "system/app/Via/Via.apk",
                "u:object_r:system_app_file:s0",
                uid=0,
                gid=0,
                mode="0640",
            )
            # Second distinct entry
            ctx.register_fs_entry(
                "system",
                "app/Via",
                "u:object_r:system_file:s0",
                uid=0,
                gid=0,
                mode="0755",
            )

            fc_path = ctx.port_images / "config" / "system_file_contexts"
            fs_path = ctx.port_images / "config" / "system_fs_config"

            fc_lines = fc_path.read_text(encoding="utf-8").splitlines()
            fs_lines = fs_path.read_text(encoding="utf-8").splitlines()

            self.assertEqual(
                fc_lines,
                [
                    r"/system/app/Via/Via\.apk u:object_r:system_app_file:s0",
                    "/system/app/Via u:object_r:system_file:s0",
                ],
            )
            self.assertEqual(
                fs_lines,
                [
                    "system/app/Via/Via.apk 0 0 0640",
                    "system/app/Via 0 0 0755",
                ],
            )

    def test_resolve_bundled_tool(self) -> None:
        ctx = PortContext.from_work_dir(REPO_ROOT)
        mkfs = ctx.resolve_tool("mkfs.erofs")
        self.assertEqual(mkfs, REPO_ROOT / "bin" / "linux-x86_64" / "mkfs.erofs")
        with self.assertRaises(FileNotFoundError):
            ctx.resolve_tool("definitely_nonexistent_tool_xyz_123")


class TestGitHubModule(unittest.TestCase):
    def test_fetch_release_latest_and_tag(self) -> None:
        fake_resp = mock.MagicMock()
        fake_resp.json.return_value = {
            "tag_name": "v1.2.3",
            "assets": [
                {
                    "name": "AnyKernel3-gt2pro-v1.2.3.zip",
                    "browser_download_url": "https://example.invalid/ak3.zip",
                },
                {
                    "name": "susfs4ksu-v1.2.3.zip",
                    "browser_download_url": "https://example.invalid/susfs.zip",
                },
            ],
        }
        with mock.patch("porter.github.requests.get", return_value=fake_resp) as mget:
            rel_latest = fetch_release("owner/repo", tag="latest")
            self.assertEqual(rel_latest["tag_name"], "v1.2.3")
            self.assertTrue(mget.call_args.args[0].endswith("/repos/owner/repo/releases/latest"))

            rel_tag = fetch_release("owner/repo", tag="v1.2.3")
            self.assertEqual(rel_tag["tag_name"], "v1.2.3")
            self.assertTrue(mget.call_args.args[0].endswith("/repos/owner/repo/releases/tags/v1.2.3"))

            asset = find_release_asset(rel_tag, r"^susfs4ksu-.*\.zip$")
            self.assertEqual(asset["name"], "susfs4ksu-v1.2.3.zip")

            with self.assertRaises(LookupError):
                find_release_asset(rel_tag, r"^missing-.*\.zip$")

    def test_download_file_zip_and_sha256_and_cache(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("hello.txt", "gt2pro")
        payload = buf.getvalue()
        expected_sha = hashlib.sha256(payload).hexdigest()

        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.__exit__.return_value = False
        fake_resp.iter_content.return_value = [payload[:16], payload[16:]]

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "sample.zip"
            with mock.patch("porter.github.requests.get", return_value=fake_resp) as mget:
                out = download_file(
                    "https://example.invalid/sample.zip",
                    dest,
                    expected_sha256=expected_sha,
                    verify_zip_archive=True,
                )
                self.assertEqual(out, dest)
                self.assertEqual(mget.call_count, 1)
                self.assertEqual(sha256_file(dest), expected_sha)
                verify_sha256(dest, expected_sha)
                verify_zip(dest)

                # Second call hits cache without another HTTP request
                out2 = download_file(
                    "https://example.invalid/sample.zip",
                    dest,
                    expected_sha256=expected_sha,
                    verify_zip_archive=True,
                )
                self.assertEqual(out2, dest)
                self.assertEqual(mget.call_count, 1)

            # Wrong SHA-256 must fail
            with self.assertRaises(ValueError):
                verify_sha256(dest, "0" * 64)

    def test_download_release_asset_uses_github_digest(self) -> None:
        payload = b"binary-content"
        digest = hashlib.sha256(payload).hexdigest()

        api_resp = mock.MagicMock()
        api_resp.json.return_value = {
            "tag_name": "v2.0",
            "assets": [
                {
                    "name": "tool.bin",
                    "browser_download_url": "https://example.invalid/tool.bin",
                    "digest": f"sha256:{digest}",
                }
            ],
        }
        dl_resp = mock.MagicMock()
        dl_resp.__enter__.return_value = dl_resp
        dl_resp.__exit__.return_value = False
        dl_resp.iter_content.return_value = [payload]

        with tempfile.TemporaryDirectory() as td:
            with mock.patch("porter.github.requests.get", side_effect=[api_resp, dl_resp]):
                path = download_release_asset("owner/repo", r"tool\.bin$", Path(td), tag="v2.0")
                self.assertTrue(path.is_file())
                self.assertEqual(sha256_file(path), digest)


class TestStagesAndCLI(unittest.TestCase):
    def test_discover_and_run_stages_skips_unimplemented(self) -> None:
        discovered = discover_stages()
        self.assertEqual([name for name, _ in discovered], [n for n, _ in STAGE_ORDER])

        with tempfile.TemporaryDirectory() as td:
            ctx = PortContext.from_work_dir(td)
            # Unknown stage must raise ValueError
            with self.assertRaises(ValueError):
                run_stages(ctx, selected=["no_such_stage"])

    def test_port_py_help_and_dump_config(self) -> None:
        res_help = subprocess.run(
            [sys.executable, str(REPO_ROOT / "port.py"), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Realme GT 2 Pro", res_help.stdout)
        self.assertIn("--pack-method", res_help.stdout)
        self.assertIn("--stages", res_help.stdout)

        res_dump = subprocess.run(
            [sys.executable, str(REPO_ROOT / "port.py"), "--dump-config"],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(res_dump.stdout)
        self.assertEqual(data["ota_pre_device"], "RED8ACL1")
        self.assertEqual(data["pack_method"], "ota")


if __name__ == "__main__":
    unittest.main()
