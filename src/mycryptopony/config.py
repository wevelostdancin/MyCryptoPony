"""Configuration skeleton (replaced by the commands agent)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    default_secret_key: str = ""
    default_public_key: str = ""
    hash_algorithm: str = "sha512"
    timeout_sec: int = 300
    start_dir: str = "~"
    croc_overwrite: bool = False
    recent_paths: list[str] = field(default_factory=list)


def config_path() -> Path:
    return Path.home() / ".config" / "mycryptopony" / "config.json"


def load_config() -> Config:
    return Config()


def save_config(config: Config) -> None:
    return None


def add_recent_path(config: Config, path: str) -> Config:
    return config
