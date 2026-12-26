"""Portable configuration and runtime state loader for byt3-lab."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT_DIR / "byt3lab.json"
LOCAL_CONFIG_PATH = ROOT_DIR / "byt3lab.local.json"


@dataclass(frozen=True)
class LabConfig:
    root_dir: Path
    vault_path: Path | None
    plugin_dirs: tuple[Path, ...]
    samples_dir: Path
    drills_dir: Path
    reports_dir: Path
    state_file: Path
    default_timeout_sec: int
    max_output_bytes: int


def _resolve_rel(root: Path, value: str) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (root / p)


def _read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def load_config(
    config_path: Path | None = None,
    vault_override: str | None = None,
    timeout_override: int | None = None,
) -> LabConfig:
    """Load config with precedence: CLI > env > byt3lab.local.json > byt3lab.json."""
    base = _read_json(config_path or DEFAULT_CONFIG_PATH)
    local = _read_json(LOCAL_CONFIG_PATH) if config_path is None else {}
    merged = {**base, **local}

    vault_raw = vault_override
    if vault_raw is None:
        vault_raw = os.environ.get("BYT3LAB_VAULT")
    if vault_raw is None:
        vault_raw = merged.get("vault_path")
    vault_path = Path(vault_raw).expanduser() if vault_raw else None

    timeout_sec = timeout_override
    if timeout_sec is None:
        env_timeout = os.environ.get("BYT3LAB_TIMEOUT")
        timeout_sec = int(env_timeout) if env_timeout else int(merged.get("default_timeout_sec", 15))

    plugin_dir_names = merged.get("plugin_dirs", ["plugins", "workspace"])
    plugin_dirs = tuple(_resolve_rel(ROOT_DIR, item) for item in plugin_dir_names)

    return LabConfig(
        root_dir=ROOT_DIR,
        vault_path=vault_path,
        plugin_dirs=plugin_dirs,
        samples_dir=_resolve_rel(ROOT_DIR, merged.get("samples_dir", "samples/generated")),
        drills_dir=_resolve_rel(ROOT_DIR, merged.get("drills_dir", "drills")),
        reports_dir=_resolve_rel(ROOT_DIR, merged.get("reports_dir", "reports")),
        state_file=_resolve_rel(ROOT_DIR, merged.get("state_file", ".byt3lab_state.json")),
        default_timeout_sec=max(1, int(timeout_sec)),
        max_output_bytes=max(4096, int(merged.get("max_output_bytes", 1_048_576))),
    )


def load_state(cfg: LabConfig) -> dict[str, Any]:
    if not cfg.state_file.exists():
        return {"drills": {"attempted": 0, "correct": 0, "history": []}, "verifications": {}}
    try:
        return json.loads(cfg.state_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {"drills": {"attempted": 0, "correct": 0, "history": []}, "verifications": {}}


def save_state(cfg: LabConfig, state: dict[str, Any]) -> None:
    cfg.state_file.parent.mkdir(parents=True, exist_ok=True)
    cfg.state_file.write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
