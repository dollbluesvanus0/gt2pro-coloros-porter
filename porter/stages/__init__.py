"""Stage protocol and pipeline runner for GT 2 Pro ColorOS/OOS porting."""

from __future__ import annotations

import importlib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from porter.context import PortContext


@runtime_checkable
class Stage(Protocol):
    """Protocol implemented by each porting pipeline stage."""

    name: str
    description: str

    def run(self, ctx: PortContext) -> None: ...


@dataclass(frozen=True)
class FunctionStage:
    """Adapter wrapping a plain ``run(ctx)`` function as a ``Stage``."""

    name: str
    description: str
    fn: Callable[[PortContext], None]

    def run(self, ctx: PortContext) -> None:
        self.fn(ctx)


# Canonical ordered pipeline stages. Stage modules may be added incrementally.
STAGE_ORDER: tuple[tuple[str, str], ...] = (
    ("fetch", "porter.stages.fetch"),
    ("extract", "porter.stages.extract"),
    ("kernel", "porter.stages.kernel"),
    ("debloat", "porter.stages.debloat"),
    ("patch_system", "porter.stages.patch_system"),
    ("patch_apps", "porter.stages.patch_apps"),
    ("play_integrity", "porter.stages.play_integrity"),
    ("pack", "porter.stages.pack"),
    ("upload", "porter.stages.upload"),
)


def _load_stage(stage_name: str, module_name: str) -> Stage | None:
    """Import ``module_name`` and extract a ``Stage`` object or ``run(ctx)`` callable."""
    try:
        mod = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name == module_name:
            return None
        raise

    stage_obj = getattr(mod, "STAGE", None)
    if stage_obj is not None and isinstance(stage_obj, Stage):
        return stage_obj

    run_fn = getattr(mod, "run", None)
    if callable(run_fn):
        desc = str(getattr(mod, "DESCRIPTION", "") or (mod.__doc__ or "").strip().splitlines()[0] if (getattr(mod, "DESCRIPTION", None) or mod.__doc__) else "")
        return FunctionStage(name=stage_name, description=desc, fn=run_fn)

    return None


def discover_stages(
    stage_order: Sequence[tuple[str, str]] = STAGE_ORDER,
) -> list[tuple[str, Stage | None]]:
    """Discover all stages in canonical order; unimplemented stages map to ``None``."""
    return [(name, _load_stage(name, mod_name)) for name, mod_name in stage_order]


def run_stages(
    ctx: PortContext,
    selected: Sequence[str] | None = None,
    *,
    skip_missing: bool = True,
    stage_order: Sequence[tuple[str, str]] = STAGE_ORDER,
) -> list[str]:
    """Run all or selected stages in order and return the list of executed stage names."""
    discovered = discover_stages(stage_order=stage_order)
    known_names = [name for name, _ in discovered]

    selected_set: set[str] | None = None
    if selected is not None:
        selected_set = {s.strip() for s in selected if s.strip()}
        unknown = sorted(selected_set - set(known_names))
        if unknown:
            raise ValueError(
                f"Unknown stage(s): {', '.join(unknown)}. Valid stages: {', '.join(known_names)}"
            )

    ctx.ensure_dirs()
    executed: list[str] = []

    for name, stage in discovered:
        if selected_set is not None and name not in selected_set:
            continue
        if stage is None:
            if skip_missing:
                ctx.log(f"Stage '{name}' is not implemented yet; skipping.", level="WARN")
                continue
            raise NotImplementedError(f"Stage '{name}' is not implemented")

        ctx.log(f"=== Stage: {name} ===", level="INFO")
        t0 = time.monotonic()
        stage.run(ctx)
        elapsed = time.monotonic() - t0
        ctx.log(f"Stage '{name}' finished in {elapsed:.1f}s", level="INFO")
        executed.append(name)

    return executed
