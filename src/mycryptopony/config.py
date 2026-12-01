"""User configuration stored as JSON under ~/.config/mycryptopony."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class Config:
    """Personal defaults and recently used paths."""

    default_secret_key: str = ""
    default_public_key: str = ""
    hash_algorithm: str = "sha512"
    timeout_sec: int = 300
    start_dir: str = "~"
    croc_overwrite: bool = False
    pq_warning_years: int = 5
    recent_paths: list[str] = field(default_factory=list)


def config_path() -> Path:
    """Return the location of the JSON config file."""
    return Path.home() / ".config" / "mycryptopony" / "config.json"


def load_config() -> Config:
    """Load known fields from JSON; missing or corrupt files yield defaults."""
    path = config_path()
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return Config()

    if not isinstance(data, dict):
        return Config()

    cfg = Config()
    for name in ("default_secret_key", "default_public_key", "hash_algorithm", "start_dir"):
        value = data.get(name)
        if isinstance(value, str):
            setattr(cfg, name, value)

    timeout = data.get("timeout_sec")
    if isinstance(timeout, int) and not isinstance(timeout, bool):
        cfg.timeout_sec = timeout

    overwrite = data.get("croc_overwrite")
    if isinstance(overwrite, bool):
        cfg.croc_overwrite = overwrite

    warning_years = data.get("pq_warning_years")
    if isinstance(warning_years, int) and not isinstance(warning_years, bool):
        cfg.pq_warning_years = warning_years

    recent = data.get("recent_paths")
    if isinstance(recent, list):
        cfg.recent_paths = [item for item in recent if isinstance(item, str)]

    return cfg


def save_config(config: Config) -> None:
    """Atomically write the config as JSON with owner-only permissions."""
    path = config_path()
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    payload = json.dumps(asdict(config), indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    os.chmod(path, 0o600)


def ensure_config() -> Path:
    """Create the config with defaults if absent; never overwrite an existing one."""
    path = config_path()
    if path.exists():
        if path.parent.is_dir():
            path.parent.chmod(0o700)
        os.chmod(path, 0o600)
        return path
    save_config(Config())
    return path


def save_recent_path(path: str) -> Config:
    """Remember a path in the config and persist it immediately."""
    config = add_recent_path(load_config(), path)
    save_config(config)
    return config


def add_recent_path(config: Config, path: str) -> Config:
    """Put a path first in the recent list, de-duplicated and capped at 10."""
    config.recent_paths = [item for item in config.recent_paths if item != path]
    config.recent_paths.insert(0, path)
    config.recent_paths = config.recent_paths[:10]
    return config
