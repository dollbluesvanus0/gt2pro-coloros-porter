"""Stage: parallel APK/JAR bytecode patching with dex-patcher and APKEditor fallback."""

from __future__ import annotations

import concurrent.futures
import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from porter.context import PortContext
from porter.github import verify_zip
from porter.tools import (
    patch_aod_gate,
    patch_apk_protection,
    patch_cos17_engineer,
    patchmethod,
)
from porter.tools_fetch import ensure_apkeditor


def purge_stale_oat(target_file: Path) -> int:
    """Remove stale ``oat/`` (``.odex``, ``.vdex``, ``.art``) artifacts next to a patched APK/JAR.

    When ``target_file`` is the sole ``.apk`` in its directory, the entire sibling
    ``oat/`` directory is removed. Otherwise only files matching ``<stem>.*`` under
    ``oat/`` are deleted and any resulting empty directories are pruned.
    """
    target_dir = target_file.parent
    oat_dir = target_dir / "oat"
    if not oat_dir.is_dir():
        return 0

    removed = 0
    if target_file.suffix.lower() == ".apk":
        other_apks = [
            p
            for p in target_dir.iterdir()
            if p.is_file() and p.suffix.lower() == ".apk" and p.name != target_file.name
        ]
        if not other_apks:
            for p in oat_dir.rglob("*"):
                if p.is_file() or p.is_symlink():
                    removed += 1
            shutil.rmtree(oat_dir, ignore_errors=True)
            return removed

    stem = target_file.stem
    for artifact in list(oat_dir.rglob(f"{stem}.*")):
        if artifact.is_file() or artifact.is_symlink():
            artifact.unlink(missing_ok=True)
            removed += 1

    # Prune empty directories bottom-up, including oat_dir itself if empty
    for directory in sorted(
        (d for d in oat_dir.rglob("*") if d.is_dir()),
        key=lambda p: len(p.parts),
        reverse=True,
    ):
        try:
            directory.rmdir()
        except OSError:
            pass
    try:
        oat_dir.rmdir()
    except OSError:
        pass

    return removed


def install_patched_artifact(src: Path, dst: Path) -> int:
    """Replace ``dst`` with ``src`` and purge stale ``oat/`` artifacts beside ``dst``."""
    shutil.copy2(src, dst)
    return purge_stale_oat(dst)


def _try_dex_patcher(
    ctx: PortContext,
    args: Sequence[str | Path],
    output_path: Path,
) -> bool:
    """Run ``coloros-tools dex-patcher <args>`` and verify ``output_path`` is a valid ZIP."""
    try:
        binary = ctx.resolve_tool("coloros-tools")
    except FileNotFoundError:
        return False

    res = ctx.run_cmd(
        [binary, "dex-patcher", *args],
        check=False,
        capture_output=True,
        quiet=True,
    )
    if res.returncode != 0 or not output_path.is_file():
        output_path.unlink(missing_ok=True)
        return False
    try:
        verify_zip(output_path)
    except ValueError:
        output_path.unlink(missing_ok=True)
        return False
    return True


def _run_apkeditor(ctx: PortContext, apkeditor_jar: Path, *args: str | Path) -> None:
    ctx.run_cmd(["java", "-jar", str(apkeditor_jar), *args], check=True)


def _is_android_17(ctx: PortContext) -> bool:
    return str(ctx.port_android_version or "").startswith("17") or (ctx.port_android_sdk or 0) >= 37


def _is_android_16_plus(ctx: PortContext) -> bool:
    ver = str(ctx.port_android_version or "")
    if ver.startswith(("16", "17", "18")):
        return True
    return (ctx.port_android_sdk or 0) >= 36


def _patch_services_smali(decoded_dir: Path) -> None:
    """Apply services.jar smali patches (ScanPackageUtils, min sig scheme, sharedUid)."""
    for smali_file in decoded_dir.rglob("ScanPackageUtils.smali"):
        patchmethod.patch_method_in_file(
            str(smali_file), {"assertMinSignatureSchemeIsValid"}, return_type="void"
        )

    for smali_file in decoded_dir.rglob("*.smali"):
        rel = smali_file.as_posix()
        if "/com/android/server/pm/" not in rel:
            continue
        text = smali_file.read_text(encoding="utf-8", errors="ignore")
        if "getMinimumSignatureSchemeVersionForTargetSdk" not in text:
            continue
        lines = text.splitlines(keepends=True)
        new_lines: list[str] = []
        idx = 0
        changed = False
        while idx < len(lines):
            if "getMinimumSignatureSchemeVersionForTargetSdk" in lines[idx]:
                move_idx = None
                reg_match = None
                for j in range(idx + 1, min(idx + 6, len(lines))):
                    m = re.match(r"^(\s*)move-result\s+([vp]\d+)", lines[j])
                    if m:
                        move_idx = j
                        reg_match = m
                        break
                if move_idx is not None and reg_match is not None:
                    indent, reg = reg_match.group(1), reg_match.group(2)
                    new_lines.append(f"{indent}const/4 {reg}, 0x0\n")
                    idx = move_idx + 1
                    changed = True
                    continue
            new_lines.append(lines[idx])
            idx += 1
        if changed:
            smali_file.write_text("".join(new_lines), encoding="utf-8", newline="")

    for smali_file in decoded_dir.rglob("ReconcilePackageUtils.smali"):
        text = smali_file.read_text(encoding="utf-8", errors="ignore")
        pattern = re.compile(
            r"^(\s*)sput-boolean\s+([vp]\d+),\s+[^\n]*ALLOW_NON_PRELOADS_SYSTEM_SHAREDUIDS",
            re.MULTILINE,
        )
        m = pattern.search(text)
        if m:
            indent, reg = m.group(1), m.group(2)
            replacement = f"{indent}const/4 {reg}, 0x1\n{m.group(0)}"
            smali_file.write_text(
                text[: m.start()] + replacement + text[m.end() :],
                encoding="utf-8",
                newline="",
            )


def patch_services(ctx: PortContext) -> bool:
    """Patch ``services.jar`` using dex-patcher or APKEditor + smali fallback."""
    target = ctx.port_images / "system" / "system" / "framework" / "services.jar"
    if not target.is_file():
        return False

    with tempfile.TemporaryDirectory(prefix="patch_services_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / "services.jar"
        out = tmp_dir / "services.patched.jar"
        shutil.copy2(target, backup)

        if _try_dex_patcher(
            ctx,
            ["patch-services", "--file", backup, "--output", out, "--require"],
            out,
        ):
            install_patched_artifact(out, target)
            ctx.log("Patched services.jar via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded)
        _patch_services_smali(decoded)
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log("Patched services.jar via APKEditor fallback", level="INFO")
        return True


def patch_framework(ctx: PortContext) -> bool:
    """Patch ``framework.jar`` (APK Protection) using dex-patcher or APKEditor fallback."""
    target = ctx.port_images / "system" / "system" / "framework" / "framework.jar"
    if not target.is_file():
        return False

    with tempfile.TemporaryDirectory(prefix="patch_framework_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / "framework.jar"
        out = tmp_dir / "framework.patched.jar"
        shutil.copy2(target, backup)

        if _try_dex_patcher(
            ctx,
            ["patch-apk-protection", "--file", backup, "--output", out, "--require"],
            out,
        ):
            install_patched_artifact(out, target)
            ctx.log("Patched framework.jar via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded, "-no-dex-debug")
        patch_apk_protection.patch_apk_protection(decoded)
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log("Patched framework.jar via APKEditor fallback", level="INFO")
        return True


def patch_oplus_services(ctx: PortContext) -> bool:
    """Patch ``oplus-services.jar`` (GMS restriction + COS17 engineer hook)."""
    target = next(ctx.port_images.rglob("oplus-services.jar"), None)
    if target is None or not target.is_file():
        return False

    is_cos17 = _is_android_17(ctx)
    with tempfile.TemporaryDirectory(prefix="patch_oplus_services_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / "oplus-services.jar"
        out = tmp_dir / "oplus-services.patched.jar"
        shutil.copy2(target, backup)

        batch_args: list[str | Path] = [
            "batch",
            "--file",
            backup,
            "--output",
            out,
            "--stub",
            "OplusBgSceneManager::isGmsRestricted=false",
        ]
        if is_cos17:
            batch_args.extend(["--require-stub", "OplusEngineerFwService::onBootPhase(I)V=void"])

        if _try_dex_patcher(ctx, batch_args, out):
            install_patched_artifact(out, target)
            ctx.log("Patched oplus-services.jar via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded)
        for smali in decoded.rglob("OplusBgSceneManager.smali"):
            patchmethod.patch_method_in_file(str(smali), {"isGmsRestricted"}, return_type="false")
        if is_cos17:
            patch_cos17_engineer.patch_engineer(decoded)
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log("Patched oplus-services.jar via APKEditor fallback", level="INFO")
        return True


def patch_aod(ctx: PortContext) -> bool:
    """Patch ``Aod.apk`` for full all-day AOD and ColorOS 16+ inspiration AOD gate."""
    target = next(ctx.port_images.rglob("Aod.apk"), None)
    if target is None or not target.is_file():
        return False

    is_a16_plus = _is_android_16_plus(ctx)
    with tempfile.TemporaryDirectory(prefix="patch_aod_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / "Aod.apk"
        out = tmp_dir / "Aod.patched.apk"
        shutil.copy2(target, backup)

        batch_args: list[str | Path] = [
            "batch",
            "--file",
            backup,
            "--output",
            out,
            "--stub",
            "com/oplus/aod/util/CommonUtils::isSupportFullAod=true",
            "--stub",
            "com/oplus/aod/util/SettingsUtils::getKeyAodAllDaySupportSettings=true",
        ]
        if is_a16_plus:
            batch_args.extend(["--inspiration-aod-gate", "--optional-aod-gate"])

        if _try_dex_patcher(ctx, batch_args, out):
            install_patched_artifact(out, target)
            ctx.log("Patched Aod.apk via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded)
        for smali in decoded.rglob("CommonUtils.smali"):
            if "com/oplus/aod/util/" in smali.as_posix():
                patchmethod.patch_method_in_file(str(smali), {"isSupportFullAod"}, return_type="true")
                if is_a16_plus and "oplus_keyguard_workshop_aod_support" in smali.read_text(
                    encoding="utf-8", errors="ignore"
                ):
                    patch_aod_gate.patch_file(smali)
        for smali in decoded.rglob("SettingsUtils.smali"):
            if "com/oplus/aod/util/" in smali.as_posix():
                patchmethod.patch_method_in_file(
                    str(smali), {"getKeyAodAllDaySupportSettings"}, return_type="true"
                )
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log("Patched Aod.apk via APKEditor fallback", level="INFO")
        return True


def patch_wallpapers(ctx: PortContext) -> bool:
    """Patch ``Wallpapers.apk`` inspiration AOD gate on ColorOS 16+."""
    target = next(ctx.port_images.rglob("Wallpapers.apk"), None)
    if target is None or not target.is_file() or not _is_android_16_plus(ctx):
        return False

    if b"oplus_keyguard_workshop_aod_support" not in target.read_bytes():
        return False

    with tempfile.TemporaryDirectory(prefix="patch_wallpapers_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / "Wallpapers.apk"
        out = tmp_dir / "Wallpapers.patched.apk"
        shutil.copy2(target, backup)

        if _try_dex_patcher(
            ctx,
            ["patch-inspiration-aod-gate", "--file", backup, "--output", out],
            out,
        ):
            install_patched_artifact(out, target)
            ctx.log("Patched Wallpapers.apk via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded)
        patched_any = False
        for smali in decoded.rglob("*.smali"):
            if "oplus_keyguard_workshop_aod_support" in smali.read_text(
                encoding="utf-8", errors="ignore"
            ):
                if patch_aod_gate.patch_file(smali):
                    patched_any = True
        if not patched_any:
            ctx.log("Wallpapers.apk has no recognizable inspiration-AOD gate; keeping original", level="WARN")
            return False
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log("Patched Wallpapers.apk via APKEditor fallback", level="INFO")
        return True


def patch_engineer(ctx: PortContext) -> bool:
    """Patch standalone ``Engineer*.apk`` if present and containing ``OplusEngineerFwService``."""
    candidates = [
        p
        for name in ("EngineerMode.apk", "Engineer.apk", "OplusEngineerMode.apk")
        for p in ctx.port_images.rglob(name)
        if p.is_file()
    ]
    if not candidates:
        return False

    target = candidates[0]
    if b"OplusEngineerFwService" not in target.read_bytes():
        return False

    with tempfile.TemporaryDirectory(prefix="patch_engineer_") as tmp:
        tmp_dir = Path(tmp)
        backup = tmp_dir / target.name
        out = tmp_dir / f"{target.stem}.patched.apk"
        shutil.copy2(target, backup)

        if _try_dex_patcher(
            ctx,
            [
                "stub-method",
                "--file",
                backup,
                "--output",
                out,
                "--class",
                "OplusEngineerFwService",
                "--method",
                "onBootPhase(I)V",
                "--return-void",
            ],
            out,
        ):
            install_patched_artifact(out, target)
            ctx.log(f"Patched {target.name} via dex-patcher", level="INFO")
            return True

        apkeditor = ensure_apkeditor(ctx.assets_dir)
        decoded = tmp_dir / "decoded"
        _run_apkeditor(ctx, apkeditor, "d", "-f", "-i", backup, "-o", decoded)
        patch_cos17_engineer.patch_engineer(decoded)
        _run_apkeditor(ctx, apkeditor, "b", "-f", "-i", decoded, "-o", out)
        verify_zip(out)
        install_patched_artifact(out, target)
        ctx.log(f"Patched {target.name} via APKEditor fallback", level="INFO")
        return True


PATCH_TARGETS = (
    ("services", patch_services),
    ("framework", patch_framework),
    ("oplus_services", patch_oplus_services),
    ("Aod", patch_aod),
    ("Wallpapers", patch_wallpapers),
    ("Engineer", patch_engineer),
)


@dataclass(frozen=True)
class PatchAppsStage:
    """Patch framework JARs and system APKs in parallel and purge stale oat artifacts."""

    name: str = "patch_apps"
    description: str = "Patch framework JARs and ColorOS APKs in parallel and purge stale oat/"

    def run(self, ctx: PortContext) -> None:
        if not ctx.port_images.is_dir():
            ctx.log("Port images directory not found; skipping app patching", level="WARN")
            return

        max_workers = max(1, ctx.config.resolve_patch_jobs())
        ctx.log(
            f"Patching APKs/JARs in parallel ({max_workers} worker(s))",
            level="INFO",
        )
        errors: list[tuple[str, Exception]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {pool.submit(fn, ctx): name for name, fn in PATCH_TARGETS}
            for fut in concurrent.futures.as_completed(future_map):
                target_name = future_map[fut]
                try:
                    fut.result()
                except Exception as exc:
                    ctx.log(f"Failed patching {target_name}: {exc}", level="ERROR")
                    errors.append((target_name, exc))

        if errors:
            summary = ", ".join(f"{name}: {exc}" for name, exc in errors)
            raise RuntimeError(f"APK/JAR patching failed: {summary}")


STAGE = PatchAppsStage()
