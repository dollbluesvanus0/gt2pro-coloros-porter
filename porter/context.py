"""Runtime context, subprocess helpers, tool resolution, and fs_config/file_contexts management."""

from __future__ import annotations

import datetime
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from porter.config import PortConfig

# Regex metacharacters escaped in Android file_contexts path patterns
_FC_ESCAPE_RE = re.compile(r"([.+*?^$\[\](){}|\\])")


def _escape_fc_path(path: str) -> str:
    return _FC_ESCAPE_RE.sub(r"\\\1", path)


@dataclass
class PortContext:
    """Shared state and utilities passed through all porting stages."""

    work_dir: Path
    build_dir: Path
    base_images: Path
    port_images: Path
    assets_dir: Path
    bin_dir: Path
    data_dir: Path
    out_dir: Path
    config: PortConfig = field(default_factory=PortConfig)

    # ROM metadata populated during extraction/analysis
    base_device: str = "RE547F"
    base_product_device: str = "RMX3300"
    port_device: str = ""
    base_android_version: str = ""
    port_android_version: str = ""
    base_android_sdk: int = 35
    port_android_sdk: int = 37
    port_os_version: str = ""
    regionmark: str = "CN"
    is_64bit_only: bool = False
    is_ab_device: bool = True
    super_size: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_work_dir(
        cls,
        work_dir: Path | str,
        config: PortConfig | None = None,
        **kwargs: Any,
    ) -> PortContext:
        """Construct a ``PortContext`` rooted at ``work_dir`` with standard directory layout."""
        root = Path(work_dir).resolve()
        build = root / "build"
        return cls(
            work_dir=root,
            build_dir=build,
            base_images=build / "baserom" / "images",
            port_images=build / "portrom" / "images",
            assets_dir=root / "assets",
            bin_dir=root / "bin",
            data_dir=root / "data",
            out_dir=root / "out",
            config=config if config is not None else PortConfig(),
            **kwargs,
        )

    def ensure_dirs(self) -> None:
        """Create required runtime directories if they do not exist."""
        for directory in (
            self.build_dir,
            self.base_images,
            self.base_images / "config",
            self.port_images,
            self.port_images / "config",
            self.assets_dir,
            self.assets_dir / "tools",
            self.out_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def log(self, msg: str, level: str = "INFO") -> None:
        """Emit a timestamped log line to stderr/stdout."""
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        stream = sys.stderr if level.upper() in {"WARN", "WARNING", "ERROR"} else sys.stdout
        print(f"[{ts}] [{level.upper()}] {msg}", file=stream, flush=True)

    def run_cmd(
        self,
        cmd: Sequence[str | os.PathLike[str]],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        capture_output: bool = False,
        quiet: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run an external command with optional env overlay and logging."""
        str_cmd = [os.fspath(c) for c in cmd]
        if not quiet:
            self.log(f"$ {' '.join(str_cmd)}", level="DEBUG")

        run_env: dict[str, str] | None = None
        if env is not None:
            run_env = os.environ.copy()
            run_env.update(env)

        return subprocess.run(
            str_cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=run_env,
            check=check,
            capture_output=capture_output,
            text=True,
        )

    def resolve_tool(self, name: str) -> Path:
        """Locate a bundled, cached, built, or system tool binary by name."""
        candidates = (
            self.bin_dir / "linux-x86_64" / name,
            self.bin_dir / "flash" / name,
            self.assets_dir / "tools" / name,
            self.work_dir / "tools-rust" / "target" / "release" / name,
        )
        for path in candidates:
            if path.is_file():
                return path

        system_path = shutil.which(name)
        if system_path:
            return Path(system_path)

        searched = ", ".join(str(p) for p in candidates)
        raise FileNotFoundError(f"Tool {name!r} not found (searched: {searched}, and PATH)")

    def run_rust_tool(
        self,
        subcmd: str,
        *args: str | os.PathLike[str],
        cwd: Path | None = None,
        check: bool = True,
        capture_output: bool = False,
        quiet: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Invoke ``coloros-tools <subcmd> ...``, building it via cargo if needed."""
        try:
            binary = self.resolve_tool("coloros-tools")
        except FileNotFoundError:
            rust_dir = self.work_dir / "tools-rust"
            if (rust_dir / "Cargo.toml").is_file() and shutil.which("cargo"):
                self.log("Building coloros-tools (release)...", level="INFO")
                self.run_cmd(
                    ["cargo", "build", "--release"],
                    cwd=rust_dir,
                    check=True,
                    quiet=quiet,
                )
                binary = rust_dir / "target" / "release" / "coloros-tools"
            else:
                raise

        return self.run_cmd(
            [binary, subcmd, *args],
            cwd=cwd,
            check=check,
            capture_output=capture_output,
            quiet=quiet,
        )

    def register_fs_entry(
        self,
        partition: str,
        rel_path: str,
        secontext: str,
        uid: int = 0,
        gid: int = 0,
        mode: str = "0644",
        *,
        target_root: Path | None = None,
    ) -> None:
        """Idempotently register a file/directory in ``<part>_file_contexts`` and ``<part>_fs_config``.

        Parameters
        ----------
        partition:
            Partition name (e.g. ``"system"``, ``"my_product"``).
        rel_path:
            Path relative to the partition root (e.g. ``"app/Via/Via.apk"``) or
            already prefixed with ``<partition>/``.
        secontext:
            SELinux security context (e.g. ``"u:object_r:system_file:s0"``).
        uid, gid:
            Numeric owner/group IDs (default ``0``).
        mode:
            Octal mode string (e.g. ``"0644"`` or ``"0755"``).
        target_root:
            Images root containing ``config/`` (defaults to ``self.port_images``).
        """
        part = partition.strip().strip("/")
        clean_rel = rel_path.strip().strip("/")
        prefix = f"{part}/"
        if clean_rel == part:
            fs_path = part
        elif clean_rel.startswith(prefix):
            fs_path = clean_rel
        elif clean_rel:
            fs_path = f"{part}/{clean_rel}"
        else:
            fs_path = part

        fc_path = f"/{_escape_fc_path(fs_path)}"
        fc_line = f"{fc_path} {secontext}"
        fs_line = f"{fs_path} {uid} {gid} {mode}"

        config_dir = (target_root if target_root is not None else self.port_images) / "config"
        config_dir.mkdir(parents=True, exist_ok=True)

        fc_file = config_dir / f"{part}_file_contexts"
        fs_file = config_dir / f"{part}_fs_config"

        _upsert_config_line(fc_file, fc_path, fc_line)
        _upsert_config_line(fs_file, fs_path, fs_line)


def _upsert_config_line(file_path: Path, key: str, new_line: str) -> None:
    """Replace existing line whose first whitespace-delimited token equals ``key``, or append."""
    lines: list[str] = []
    if file_path.is_file():
        lines = file_path.read_text(encoding="utf-8").splitlines()

    replaced = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token = stripped.split(None, 1)[0]
        if token == key:
            lines[idx] = new_line
            replaced = True
            break

    if not replaced:
        lines.append(new_line)

    file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
