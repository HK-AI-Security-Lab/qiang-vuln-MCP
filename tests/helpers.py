from __future__ import annotations

import inspect
import json
from dataclasses import fields, is_dataclass
from importlib import import_module
from pathlib import Path
from typing import Any, Iterable

import pytest


def require_attr(module_name: str, attr_name: str) -> Any:
    try:
        module = import_module(module_name)
    except ModuleNotFoundError as exc:
        pytest.fail(
            f"Missing module '{module_name}'. Create it under src/ before running this test. "
            f"Original error: {exc}"
        )
    if not hasattr(module, attr_name):
        pytest.fail(f"Module '{module_name}' must expose '{attr_name}'.")
    return getattr(module, attr_name)


def require_dataclass(module_name: str, class_name: str) -> type:
    cls = require_attr(module_name, class_name)
    if not is_dataclass(cls):
        pytest.fail(f"'{module_name}.{class_name}' must be a dataclass.")
    return cls


def dataclass_field_names(cls: type) -> list[str]:
    return [f.name for f in fields(cls)]


def pick_kwargs(func: Any, provided: dict[str, Any]) -> dict[str, Any]:
    sig = inspect.signature(func)
    result: dict[str, Any] = {}
    missing: list[str] = []

    for name, param in sig.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if name in provided:
            result[name] = provided[name]
        elif param.default is inspect._empty:
            missing.append(name)

    if missing:
        pytest.fail(
            f"Function '{func.__module__}.{func.__name__}' requires unsupported args {missing}. "
            "Align function signature with dev.md contract or update tests accordingly."
        )
    return result


def get_value(obj: Any, key: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(key)
    return getattr(obj, key, None)


def assert_has_keys(item: Any, keys: Iterable[str]) -> None:
    for key in keys:
        value = get_value(item, key)
        assert value is not None, f"Missing required field '{key}' in {item!r}"


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(row, ensure_ascii=False) + "\n" for row in rows]
    path.write_text("".join(lines), encoding="utf-8")
