"""Tests for ScrupleOS configuration loading and fail-closed validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from scruple_os.config import ConfigError, load_config

# Official BIP-340 spec test vector #0 (public)
SAMPLE_NPUB = "npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266"
SAMPLE_PUB_HEX = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
SAMPLE_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"


def test_local_default_loads_with_zero_env(tmp_path: Path) -> None:
    cfg = load_config(env={}, overrides={"log_dir": tmp_path})
    assert cfg.mode == "local"
    assert cfg.bind == "127.0.0.1"
    assert cfg.port == 8787
    assert cfg.auth_mode == "none"
    assert cfg.auth_required is False
    assert cfg.is_loopback is True


def test_non_loopback_without_auth_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Refusing to bind non-loopback"):
        load_config(
            env={},
            overrides={"bind": "0.0.0.0", "log_dir": tmp_path},
        )


def test_non_loopback_allows_explicit_unsafe_override(tmp_path: Path) -> None:
    cfg = load_config(
        env={},
        overrides={"bind": "0.0.0.0", "unsafe_lan_no_auth": True, "log_dir": tmp_path},
    )
    assert cfg.bind == "0.0.0.0"
    assert cfg.unsafe_lan_no_auth is True


def test_non_loopback_allows_nostr_auth_with_valid_npub(tmp_path: Path) -> None:
    cfg = load_config(
        env={},
        overrides={
            "bind": "0.0.0.0",
            "auth_mode": "nostr",
            "allowed_npubs": SAMPLE_NPUB,
            "expected_url": "http://192.168.1.50:8787/api/v1/auth/login",
            "log_dir": tmp_path,
        },
    )
    assert cfg.auth_required is True
    assert SAMPLE_PUB_HEX in cfg.allowed_pubkeys_hex


def test_server_mode_fails_closed_on_empty_or_invalid_allowlist(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="allowed_npubs"):
        load_config(env={}, overrides={"mode": "server", "log_dir": tmp_path})

    with pytest.raises(ConfigError, match="nsec"):
        load_config(
            env={},
            overrides={
                "mode": "server",
                "allowed_npubs": SAMPLE_NSEC,
                "log_dir": tmp_path,
            },
        )

    with pytest.raises(ConfigError, match="Invalid entry"):
        load_config(
            env={},
            overrides={
                "mode": "server",
                "allowed_npubs": "npub1badchecksum",
                "log_dir": tmp_path,
            },
        )


def test_toml_env_cli_precedence(tmp_path: Path) -> None:
    toml_file = tmp_path / "scruple-os.toml"
    toml_file.write_text(
        f"""
[server]
mode = "server"
deploy_target = "vps"
bind = "127.0.0.1"
port = 9001
base_path = "/scruple/"
behind_tls = true

[storage]
log_dir = "{tmp_path}"

[auth]
mode = "nostr"
allowed_npubs = ["{SAMPLE_NPUB}"]
expected_url = "https://scruple.example.org/scruple/api/v1/auth/login"
session_ttl_secs = 3600
""",
        encoding="utf-8",
    )
    env = {"SCRUPLE_OS_PORT": "9002", "SCRUPLE_OS_BASE_PATH": "/dash/"}
    cfg = load_config(
        config_path=toml_file,
        env=env,
        overrides={"port": 9003},
    )
    assert cfg.mode == "server"
    assert cfg.deploy_target == "vps"
    assert cfg.port == 9003
    assert cfg.base_path == "/dash"
    assert cfg.cookie_path() == "/dash/"
    assert cfg.behind_tls is True
    assert cfg.session_ttl_secs == 3600
