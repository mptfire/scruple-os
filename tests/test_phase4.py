"""Tests for Phase 4: branding assets, init/allowlist CLI, and packaging."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from scruple_os.config import load_config
from scruple_os.server import create_server

SAMPLE_NPUB = "npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266"
SAMPLE_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
SAMPLE_PAYOUT = "xsl1:" + ("ab" * 32)


def _http_req(url: str) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def test_brand_assets_routes_and_path_traversal_guard(tmp_path: Path) -> None:
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": tmp_path})
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        st, hdrs, raw = _http_req(f"{base}/favicon.ico")
        assert st == 200
        assert "icon" in {k.lower(): v for k, v in hdrs.items()}["content-type"]
        assert len(raw) > 100

        st, hdrs, raw = _http_req(f"{base}/site.webmanifest")
        assert st == 200
        manifest = json.loads(raw)
        assert manifest["theme_color"] == "#8b5cf6"

        st, hdrs, raw = _http_req(f"{base}/static/brand.css")
        assert st == 200
        assert "text/css" in {k.lower(): v for k, v in hdrs.items()}["content-type"]
        assert b"#8b5cf6" in raw

        st, hdrs, raw = _http_req(f"{base}/static/assets/icon-512.png")
        assert st == 200
        assert raw[:8] == b"\x89PNG\r\n\x1a\n"

        st, hdrs, raw = _http_req(f"{base}/static/assets/logo.svg")
        assert st == 200
        assert b"<svg" in raw

        st, _, _ = _http_req(f"{base}/static/assets/..%2Findex.html")
        assert st in (400, 404)
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_init_and_allowlist(tmp_path: Path) -> None:
    out_toml = tmp_path / "scruple-os.toml"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "scruple_os",
            "init",
            "--non-interactive",
            "--target",
            "vps",
            "--base-path",
            "/scruple",
            "--behind-tls",
            "--allowed-npub",
            SAMPLE_NPUB,
            "--expected-url",
            "https://example.com/scruple/api/v1/auth/login",
            "--rig-id",
            "rig-1",
            "--watch-address",
            SAMPLE_PAYOUT,
            "--enable-ingest",
            "--nip46-enabled",
            "--output",
            str(out_toml),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_toml.exists()

    cfg = load_config(config_path=out_toml, env={})
    assert cfg.mode == "server"
    assert cfg.deploy_target == "vps"
    assert cfg.base_path == "/scruple"
    assert cfg.behind_tls is True
    assert cfg.ingest_enabled is True
    assert "rig-1" in cfg.ingest_rig_tokens
    assert cfg.nip46_enabled is True
    assert cfg.watch_only_addresses == [SAMPLE_PAYOUT]

    # Init rejects nsec1
    bad_init = subprocess.run(
        [
            sys.executable,
            "-m",
            "scruple_os",
            "init",
            "--non-interactive",
            "--target",
            "vps",
            "--allowed-npub",
            SAMPLE_NSEC,
            "--output",
            str(tmp_path / "bad.toml"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_init.returncode == 2

    # Allowlist list & add (valid + reject nsec)
    second_hex = "ab" * 32
    add_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "scruple_os",
            "allowlist",
            "add",
            second_hex,
            "--config",
            str(out_toml),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert add_ok.returncode == 0
    assert second_hex in json.loads(add_ok.stdout)["allowed_npubs"]

    add_nsec = subprocess.run(
        [
            sys.executable,
            "-m",
            "scruple_os",
            "allowlist",
            "add",
            SAMPLE_NSEC,
            "--config",
            str(out_toml),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert add_nsec.returncode == 2


def test_packaging_files_and_install_script_syntax() -> None:
    root = Path(__file__).resolve().parents[1]
    required = [
        "Dockerfile",
        "docker-compose.yml",
        "install.sh",
        "API.md",
        "brand/BRAND.md",
        "brand/icon-1024.png",
        "brand/hero-banner.png",
        "brand/auth-badge-512.png",
        "deploy/systemd/scruple-os-server.service",
        "deploy/systemd/scruple-os-collector.service",
        "deploy/systemd/scruple-os-collector.timer",
        "deploy/umbrel/umbrel-app.yml",
        "deploy/umbrel/docker-compose.yml",
        "deploy/umbrel/icon.svg",
        "deploy/start9/manifest.yaml",
        "deploy/start9/icon.png",
        "deploy/start9/instructions.md",
        "deploy/vps/Caddyfile.snippet",
        "deploy/vps/scruple-os-vps.service",
        "scruple_os/static/assets/og-banner.png",
        "scruple_os/static/assets/badge-128.png",
    ]
    for rel in required:
        assert (root / rel).exists(), f"Missing deliverable: {rel}"

    proc = subprocess.run(
        ["bash", "-n", str(root / "install.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
