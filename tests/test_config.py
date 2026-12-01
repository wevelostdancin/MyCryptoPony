"""Tests for stdlib JSON configuration."""

import json
import os
from pathlib import Path

import pytest

from mycryptopony import config as config_module
from mycryptopony.config import (
    Config,
    add_recent_path,
    config_path,
    ensure_config,
    load_config,
    save_config,
    save_recent_path,
)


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


def test_ensure_config_creates_defaults_with_owner_only_permissions(conf_path: Path) -> None:
    assert not conf_path.exists()

    assert ensure_config() == conf_path

    assert json.loads(conf_path.read_text(encoding="utf-8")) == Config().__dict__
    assert conf_path.stat().st_mode & 0o777 == 0o600
    assert conf_path.parent.stat().st_mode & 0o777 == 0o700


def test_ensure_config_never_overwrites_existing_config(conf_path: Path) -> None:
    conf_path.parent.mkdir(parents=True)
    conf_path.write_text('{"hash_algorithm": "blake3"}', encoding="utf-8")

    assert ensure_config() == conf_path
    assert conf_path.read_text(encoding="utf-8") == '{"hash_algorithm": "blake3"}'


def test_save_config_replaces_atomically_with_fsynced_owner_only_temp(
    conf_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_replace = os.replace
    seen: dict[str, object] = {}
    fsynced: list[int] = []

    def spy_replace(src: str, dst: str) -> None:
        temp = Path(src)
        seen["temp_parent"] = temp.parent
        seen["temp_mode"] = temp.stat().st_mode & 0o777
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy_replace)
    monkeypatch.setattr(os, "fsync", lambda fd: fsynced.append(fd))

    save_config(Config(hash_algorithm="blake3"))

    assert seen["temp_parent"] == conf_path.parent
    assert seen["temp_mode"] == 0o600
    assert fsynced
    assert conf_path.stat().st_mode & 0o777 == 0o600
    assert not list(conf_path.parent.glob("*.tmp"))


def test_save_config_keeps_original_on_failed_replace(
    conf_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf_path.parent.mkdir(parents=True)
    conf_path.write_text("ORIGINAL", encoding="utf-8")

    def fail(src: str, dst: str) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail)

    with pytest.raises(OSError):
        save_config(Config(hash_algorithm="blake3"))

    assert conf_path.read_text(encoding="utf-8") == "ORIGINAL"
    assert not list(conf_path.parent.glob("*.tmp"))


def test_save_recent_path_updates_and_persists(conf_path: Path) -> None:
    save_recent_path("/tmp/alpha")
    save_recent_path("/tmp/beta")

    assert load_config().recent_paths == ["/tmp/beta", "/tmp/alpha"]
    assert conf_path.stat().st_mode & 0o777 == 0o600


def test_save_recent_path_caps_at_ten(conf_path: Path) -> None:
    for index in range(12):
        save_recent_path(f"/tmp/p{index}")

    recent = load_config().recent_paths
    assert len(recent) == 10
    assert recent[0] == "/tmp/p11"
