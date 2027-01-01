"""Tests for Phase 3: opt-in NIP-46 config, CSP, vendored bundle route, and integrity."""

from __future__ import annotations

import hashlib
import json
import subprocess
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from scruple_os.config import ConfigError, load_config
from scruple_os.server import create_server
from tests.test_server import TEST_PRIV_1, _xonly_pubkey_hex


def _http_req(url: str) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def test_vendored_nip46_bundle_integrity_and_syntax() -> None:
    static_dir = Path(__file__).resolve().parents[1] / "scruple_os" / "static"
    bundle = static_dir / "nip46.bundle.js"
    manifest = static_dir / "VENDORED-NIP46.txt"
    assert bundle.exists()
    assert manifest.exists()

    actual_sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
    assert f"SHA-256: {actual_sha}" in manifest.read_text(encoding="utf-8")

    proc = subprocess.run(
        ["node", "--check", str(bundle)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_nip46_relay_validation_blocks_csp_injection(tmp_path: Path) -> None:
    for bad in (
        ["javascript:alert(1)"],
        ["wss://relay.example; script-src *"],
        ["http://not-websocket.example"],
        ['wss://bad"quote.example'],
        ["wss://bad space.example"],
    ):
        with pytest.raises(ConfigError, match="Invalid NIP-46 relay"):
            load_config(
                env={},
                overrides={"nip46_enabled": True, "nip46_relays": bad, "log_dir": tmp_path},
            )

    with pytest.raises(ConfigError, match="at least one valid relay"):
        load_config(
            env={},
            overrides={"nip46_enabled": True, "nip46_relays": [], "log_dir": tmp_path},
        )


def test_nip46_route_and_csp_disabled_by_default(tmp_path: Path) -> None:
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": tmp_path})
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        st, hdrs, raw = _http_req(f"{base}/api/v1/auth/status")
        assert st == 200
        status = json.loads(raw)
        assert status["nip46_enabled"] is False
        assert status["nip46_relays"] == []
        csp = {k.lower(): v for k, v in hdrs.items()}["content-security-policy"]
        assert "connect-src 'self';" in csp

        st_js, _, _ = _http_req(f"{base}/static/nip46.bundle.js")
        assert st_js == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_nip46_route_and_csp_when_enabled(tmp_path: Path) -> None:
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV_1)
    cfg = load_config(
        env={},
        overrides={
            "mode": "server",
            "bind": "127.0.0.1",
            "port": 0,
            "allowed_npubs": allowed_pub,
            "expected_url": "http://127.0.0.1/api/v1/auth/login",
            "nip46_enabled": True,
            "nip46_relays": ["wss://nos.lol", "ws://192.0.2.10:4848"],
            "log_dir": tmp_path,
        },
    )
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        st, hdrs, raw = _http_req(f"{base}/api/v1/auth/status")
        assert st == 200
        status = json.loads(raw)
        assert status["nip46_enabled"] is True
        assert status["nip46_relays"] == ["wss://nos.lol", "ws://192.0.2.10:4848"]
        assert "whitelist" not in status

        csp = {k.lower(): v for k, v in hdrs.items()}["content-security-policy"]
        assert "connect-src 'self' wss: ws://192.0.2.10:4848;" in csp

        st_js, hdrs_js, js_raw = _http_req(f"{base}/static/nip46.bundle.js")
        assert st_js == 200
        assert "javascript" in {k.lower(): v for k, v in hdrs_js.items()}["content-type"]
        assert b"ScrupleNIP46" in js_raw
    finally:
        srv.shutdown()
        srv.server_close()
