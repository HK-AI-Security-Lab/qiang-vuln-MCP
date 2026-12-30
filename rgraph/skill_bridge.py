"""Bridge to bundled (or external) reasoning-graph-skill validation, linting & HTML renderer.

Zero hardcoded machine paths: automatically resolves `RGRAPH_SKILL_ROOT` env var,
package-bundled `rgraph/_bundled/skill`, or a sibling `reasoning-graph-skill` checkout.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import yaml


def resolve_skill_root(explicit: Path | str | None = None) -> Path:
    if explicit is not None:
        ep = Path(explicit)
        if (ep / "scripts" / "rg_validate.py").exists():
            return ep.resolve()
    env_val = os.environ.get("RGRAPH_SKILL_ROOT")
    if env_val:
        env_p = Path(env_val)
        if (env_p / "scripts" / "rg_validate.py").exists():
            return env_p.resolve()

    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_bundled" / "skill",
        pkg_dir.parent / "reasoning-graph-skill",
    ]
    for c in candidates:
        if (c / "scripts" / "rg_validate.py").exists():
            return c.resolve()
    return (pkg_dir / "_bundled" / "skill").resolve()


DEFAULT_SKILL_ROOT = resolve_skill_root()


def _load_script_module(skill_root: Path | None, script_name: str):
    root = resolve_skill_root(skill_root)
    script_path = root / "scripts" / script_name
    if not script_path.exists():
        raise FileNotFoundError(f"Missing reasoning-graph-skill script: {script_path}")
    mod_name = f"_rg_skill_{script_path.stem}"
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def validate_yaml(yaml_path: str | Path, skill_root: Path | None = None) -> list[str]:
    yp = Path(yaml_path)
    data = yaml.safe_load(yp.read_text(encoding="utf-8")) or {}
    mod = _load_script_module(skill_root, "rg_validate.py")
    return list(mod.validate(data))


def run_skill_script(
    script_name: str,
    args: list[str],
    skill_root: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    root = resolve_skill_root(skill_root)
    script_path = root / "scripts" / script_name
    return subprocess.run(
        [sys.executable, str(script_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


def render_html(
    yaml_path: str | Path,
    output_path: str | Path,
    *,
    skill_root: Path | None = None,
    force: bool = False,
) -> Path:
    root = resolve_skill_root(skill_root)
    mod = _load_script_module(root, "rg_render.py")
    template_path = root / "assets" / "rg-viewer.html"
    return mod.build(Path(yaml_path), template_path, Path(output_path), force=force)
