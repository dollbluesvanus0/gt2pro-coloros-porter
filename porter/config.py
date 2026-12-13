"""Declarative configuration for Realme GT 2 Pro ColorOS/OOS 16-17 porting.

Configuration precedence (highest to lowest):
1. CLI overrides
2. ``PORT_*`` environment variables
3. ``port.toml`` values
4. Built-in defaults
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

DEFAULT_PORT_PARTS: tuple[str, ...] = (
    "system",
    "system_ext",
    "product",
    "my_product",
    "my_engineering",
    "my_stock",
    "my_heytap",
    "my_carrier",
    "my_region",
    "my_bigball",
    "my_manifest",
    "my_company",
    "my_preload",
)

VALID_PACK_METHODS = frozenset({"ota", "fastboot", "dsu"})
VALID_OTA_ENGINES = frozenset({"auto", "rust", "delta", "stock"})
VALID_PAYLOAD_COMPRESSIONS = frozenset({"fast-xz", "xz", "bz2", "none"})

# Environment variable aliases checked only when the primary PORT_<FIELD> var is unset.
_ENV_ALIASES: dict[str, tuple[str, ...]] = {
    "pixeldrain_api_key": ("PIXELDRAIN_API_KEY",),
    "base_rom_url": ("BASE_ROM_URL",),
    "port_rom_url": ("PORT_ROM_URL",),
    "second_port_rom_url": ("SECOND_PORT_ROM_URL",),
}


def _parse_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in {"1", "true", "yes", "on"}:
            return True
        if norm in {"0", "false", "no", "off", ""}:
            return False
    raise ValueError(f"Invalid boolean value for {field_name!r}: {value!r}")


def _parse_str_list(value: Any, field_name: str) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        parts = [p.strip() for p in value.replace(",", " ").split() if p.strip()]
        return parts
    raise ValueError(f"Invalid list value for {field_name!r}: {value!r}")


def _flatten_toml(data: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten one level of TOML tables so both sectioned and flat keys work."""
    flat: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, Mapping):
            for sub_key, sub_val in value.items():
                flat[sub_key] = sub_val
        else:
            flat[key] = value
    return flat


@dataclass
class PortConfig:
    """Complete porting configuration for Realme GT 2 Pro (RMX3300/RMX3301/RE547F/RED8ACL1)."""

    # ROM sources & partitions
    base_rom_url: str = ""
    port_rom_url: str = ""
    second_port_rom_url: str = ""
    port_parts: list[str] = field(default_factory=lambda: list(DEFAULT_PORT_PARTS))

    # Packing & OTA settings
    pack_method: str = "ota"
    pack_dsu: bool = True
    ota_pre_device: str = "RED8ACL1"
    ota_engine: str = "auto"
    erofs_compression: str = "lz4hc,12"
    payload_compression: str = "fast-xz"
    repack_with_ext4: bool = False
    remove_data_encryption: bool = False
    pack_jobs: str = "auto"
    patch_jobs: str = "auto"

    # Kernel & custom boot images
    kernel_release_tag: str = "latest"
    susfs_module_repo: str = "dollbluesvanus0/android_kernel_common_oneplus_sm8450"
    custom_kernel: str = ""
    custom_recovery: str = ""
    custom_dtbo: str = ""
    custom_vendor_boot: str = ""

    # Play Integrity & KernelSU
    rezygisk_repo: str = "PerformanC/ReZygisk"
    pif_repo: str = "osm0sis/PlayIntegrityFork"
    enable_play_integrity_preset: bool = True
    teesim_payload_url: str = ""
    pi_keybox_path: str = ""
    ksu_manager_run_id: str = "latest"
    ksu_manager_sha256: str = ""

    # Preinstalled apps
    install_via: bool = True
    install_play_store: bool = True
    install_kernelsu: bool = True
    install_keyboard: bool = True

    # Runtime tweaks
    ui_boot_dexopt: bool = True
    logd_lite: bool = True
    logd_size: str = "256K"

    # Upload
    pixeldrain_api_key: str = ""

    @classmethod
    def load(
        cls,
        toml_path: Path | str | None = None,
        *,
        env: Mapping[str, str] | None = None,
        cli_overrides: Mapping[str, Any] | None = None,
    ) -> PortConfig:
        """Load configuration from TOML, then apply ``PORT_*`` env vars and CLI overrides."""
        cfg = cls()
        field_map = {f.name: f for f in fields(cls)}

        # 1. Load port.toml
        if toml_path is not None:
            path = Path(toml_path)
            if path.is_file():
                with path.open("rb") as fh:
                    raw = tomllib.load(fh)
                flat = _flatten_toml(raw)
                for key, val in flat.items():
                    if key in field_map:
                        cfg._set_coerced(key, val)

        # 2. Apply PORT_* environment variables
        env_map = os.environ if env is None else env
        for name in field_map:
            env_key = f"PORT_{name.upper()}"
            raw_val: str | None = env_map.get(env_key)
            if raw_val is None:
                for alias in _ENV_ALIASES.get(name, ()):
                    if alias in env_map:
                        raw_val = env_map[alias]
                        break
            if raw_val is not None:
                cfg._set_coerced(name, raw_val)

        # 3. Apply CLI overrides (skip None values)
        if cli_overrides:
            for key, val in cli_overrides.items():
                if val is not None and key in field_map:
                    cfg._set_coerced(key, val)

        cfg.validate()
        return cfg

    def _set_coerced(self, name: str, value: Any) -> None:
        current = getattr(self, name)
        if isinstance(current, bool):
            setattr(self, name, _parse_bool(value, name))
        elif isinstance(current, list):
            setattr(self, name, _parse_str_list(value, name))
        else:
            setattr(self, name, str(value))

    def validate(self) -> None:
        """Validate enumerated configuration values."""
        if self.pack_method not in VALID_PACK_METHODS:
            raise ValueError(
                f"Invalid pack_method {self.pack_method!r}; expected one of {sorted(VALID_PACK_METHODS)}"
            )
        if self.ota_engine not in VALID_OTA_ENGINES:
            raise ValueError(
                f"Invalid ota_engine {self.ota_engine!r}; expected one of {sorted(VALID_OTA_ENGINES)}"
            )
        if self.payload_compression not in VALID_PAYLOAD_COMPRESSIONS:
            raise ValueError(
                f"Invalid payload_compression {self.payload_compression!r}; "
                f"expected one of {sorted(VALID_PAYLOAD_COMPRESSIONS)}"
            )
        for job_field in ("pack_jobs", "patch_jobs"):
            val = getattr(self, job_field)
            if val != "auto":
                try:
                    n = int(val)
                except ValueError as exc:
                    raise ValueError(
                        f"Invalid {job_field} {val!r}; expected 'auto' or integer 1..32"
                    ) from exc
                if not (1 <= n <= 32):
                    raise ValueError(f"{job_field} must be between 1 and 32, got {n}")

    def resolve_pack_jobs(self) -> int:
        if self.pack_jobs != "auto":
            return int(self.pack_jobs)
        return min(os.cpu_count() or 2, 2)

    def resolve_patch_jobs(self) -> int:
        if self.patch_jobs != "auto":
            return int(self.patch_jobs)
        return min(os.cpu_count() or 2, 4)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
