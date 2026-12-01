"""Tests for stdlib JSON configuration."""

import json
from pathlib import Path

import pytest

from mycryptopony import config as config_module
from mycryptopony.config import Config, add_recent_path, config_path, load_config, save_config


@pytest.fixture
def conf_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / ".config" / "mycryptopony" / "config.json"
    monkeypatch.setattr(config_module, "config_path", lambda: path)
    return path


def test_defaults() -> None:
    cfg = Config()
    assert cfg.default_secret_key == ""
    assert cfg.default_public_key == ""
    assert cfg.hash_algorithm == "sha512"
    assert cfg.timeout_sec == 300
    assert cfg.start_dir == "~"
    assert cfg.croc_overwrite is False
    assert cfg.recent_paths == []


def test_config_path_under_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert config_path() == tmp_path / ".config" / "mycryptopony" / "config.json"


def test_load_missing_file_returns_defaults(conf_path: Path) -> None:
    assert not conf_path.exists()
    assert load_config() == Config()


def test_load_corrupt_json_returns_defaults(conf_path: Path) -> None:
    conf_path.parent.mkdir(parents=True)
    conf_path.write_text("{not json", encoding="utf-8")
    assert load_config() == Config()


def test_load_non_object_returns_defaults(conf_path: Path) -> None:
    conf_path.parent.mkdir(parents=True)
    conf_path.write_text("[1, 2, 3]", encoding="utf-8")
    assert load_config() == Config()


def test_save_creates_parent_dirs(conf_path: Path) -> None:
    assert not conf_path.parent.exists()
    save_config(Config(hash_algorithm="blake3", timeout_sec=42, croc_overwrite=True))
    assert conf_path.parent.is_dir()
    assert conf_path.is_file()


def test_save_load_round_trip(conf_path: Path) -> None:
    cfg = Config(
        default_secret_key="/keys/minisign.key",
        default_public_key="/keys/minisign.pub",
        hash_algorithm="blake3",
        timeout_sec=42,
        start_dir="/tmp",
        croc_overwrite=True,
        recent_paths=["/tmp/a", "/tmp/b"],
    )
    save_config(cfg)
    assert json.loads(conf_path.read_text(encoding="utf-8"))["hash_algorithm"] == "blake3"
    assert load_config() == cfg


def test_load_ignores_unknown_fields_and_bad_types(conf_path: Path) -> None:
    conf_path.parent.mkdir(parents=True)
    conf_path.write_text(
        json.dumps(
            {
                "hash_algorithm": "blake3",
                "timeout_sec": "not-an-int",
                "recent_paths": "not-a-list",
                "croc_overwrite": "yes",
                "unknown_field": 1,
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config()
    assert cfg.hash_algorithm == "blake3"
    assert cfg.timeout_sec == 300
    assert cfg.recent_paths == []
    assert cfg.croc_overwrite is False
    assert not hasattr(cfg, "unknown_field")


def test_add_recent_path_dedupes_moves_to_front_and_caps_at_ten() -> None:
    cfg = Config(recent_paths=[f"/tmp/p{i}" for i in range(10)])

    result = add_recent_path(cfg, "/tmp/p9")

    assert result is cfg
    assert len(cfg.recent_paths) == 10
    assert cfg.recent_paths[0] == "/tmp/p9"
    assert cfg.recent_paths.count("/tmp/p9") == 1
    assert "/tmp/p8" in cfg.recent_paths  # still within the 10-entry cap


def test_add_recent_path_new_entry_keeps_ten() -> None:
    cfg = Config(recent_paths=[f"/tmp/p{i}" for i in range(10)])

    add_recent_path(cfg, "/tmp/new")

    assert len(cfg.recent_paths) == 10
    assert cfg.recent_paths[0] == "/tmp/new"
    assert cfg.recent_paths[-1] == "/tmp/p8"
