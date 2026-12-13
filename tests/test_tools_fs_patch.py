"""Unit tests for porter/tools/fs_patch.py and imports of remaining tool modules."""

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from porter.tools import fs_patch, patch_aod_gate, patchmethod, smalikit


class FsPatchTests(unittest.TestCase):
    def test_patch_fs_config_adds_missing_entries(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            part = root / "system_ext"
            (part / "bin").mkdir(parents=True)
            (part / "bin" / "tool").write_bytes(b"bin")
            (part / "etc").mkdir(parents=True)
            (part / "etc" / "prop.conf").write_text("a=1\n", encoding="utf-8")

            fs_cfg = root / "system_ext_fs_config"
            fs_cfg.write_text("system_ext 0 0 0755\n", encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                added = fs_patch.patch_fs_config(part, fs_cfg)

            self.assertGreater(added, 0)
            lines = fs_cfg.read_text(encoding="utf-8").splitlines()
            self.assertIn("system_ext/bin/tool 0 0 0755", lines)
            self.assertIn("system_ext/etc/prop.conf 0 0 0644", lines)

    def test_patch_file_contexts_adds_missing_and_skips_non_ascii(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            part = root / "odm"
            (part / "lib64").mkdir(parents=True)
            (part / "lib64" / "libFilterWrapper.so").write_bytes(b"so")
            (part / "etc").mkdir(parents=True)
            (part / "etc" / "regular.xml").write_text("<x/>", encoding="utf-8")
            (part / "etc" / "中文.txt").write_text("skip", encoding="utf-8")

            ctx = root / "odm_file_contexts"
            ctx.write_text("/odm u:object_r:vendor_file:s0\n", encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                added = fs_patch.patch_file_contexts(part, ctx)

            self.assertGreater(added, 0)
            content = ctx.read_text(encoding="utf-8")
            self.assertIn(r"/odm/lib64/libFilterWrapper\.so u:object_r:same_process_hal_file:s0", content)
            self.assertIn(r"/odm/etc/regular\.xml u:object_r:vendor_file:s0", content)
            self.assertNotIn("中文", content)

    def test_auxiliary_smali_tools_importable(self):
        self.assertTrue(callable(patch_aod_gate.patch_file))
        self.assertTrue(callable(patchmethod.patch_method_in_file))
        self.assertTrue(hasattr(smalikit, "SmaliKit"))


if __name__ == "__main__":
    unittest.main()
