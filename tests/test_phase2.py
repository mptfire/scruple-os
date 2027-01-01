"""Tests for Phase 2: rate limiting, signed per-rig ingest, collector push, and Prometheus /metrics."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from scruple_os.auth import sign_ingest_payload
from scruple_os.collector import push_record
from scruple_os.config import ConfigError, load_config
from scruple_os.server import create_server
from tests.test_server import TEST_PRIV_1, _make_signed_event, _sample_record, _xonly_pubkey_hex

RIG_TOKEN = "test-rig-token-" + ("0" * 24)
SCRAPE_TOKEN = "s1s2s3s4s5s6s1s2s3s4s5s6s1s2s3s4s5s6s1s2"


def _http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def test_ingest_and_metrics_config_fail_closed(tmp_path: Path) -> None:
    # local/docker: zero-token boot is allowed (ingest stays closed; routes return 404)
    cfg_zero = load_config(
        env={},
        overrides={"ingest_enabled": True, "log_dir": tmp_path},
    )
    assert cfg_zero.ingest_enabled is True and cfg_zero.ingest_rig_tokens == {}
    # vps: zero-token ingest is fail-fast
    with pytest.raises(ConfigError, match="ingest.rig_tokens"):
        load_config(
            env={},
            overrides={"ingest_enabled": True, "deploy_target": "vps", "log_dir": tmp_path},
        )

    with pytest.raises(ConfigError, match="at least 32 characters"):
        load_config(
            env={},
            overrides={
                "ingest_enabled": True,
                "ingest_rig_tokens": {"rig-1": "short"},
                "log_dir": tmp_path,
            },
        )

    with pytest.raises(ConfigError, match="metrics.scrape_token"):
        load_config(
            env={},
            overrides={"metrics_scrape_token": "too-short", "log_dir": tmp_path},
        )


def test_auth_rate_limiting_and_proxy_header_isolation(tmp_path: Path) -> None:
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV_1)

    # 1. trust_proxy_headers=False: rotating X-Forwarded-For does NOT bypass limit
    cfg = load_config(
        env={},
        overrides={
            "mode": "server",
            "bind": "127.0.0.1",
            "port": 0,
            "allowed_npubs": allowed_pub,
            "expected_url": "http://127.0.0.1/api/v1/auth/login",
            "auth_rate_limit_per_min": 2,
            "trust_proxy_headers": False,
            "log_dir": tmp_path,
        },
    )
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        assert _http_req(f"{base}/api/v1/auth/challenge", "POST", {"X-Forwarded-For": "1.1.1.1"}, b"")[0] == 200
        assert _http_req(f"{base}/api/v1/auth/challenge", "POST", {"X-Forwarded-For": "2.2.2.2"}, b"")[0] == 200
        st, hdrs, _ = _http_req(f"{base}/api/v1/auth/challenge", "POST", {"X-Forwarded-For": "3.3.3.3"}, b"")
        assert st == 429
        assert "retry-after" in {k.lower(): v for k, v in hdrs.items()}
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. trust_proxy_headers=True: distinct X-Forwarded-For gets separate buckets
    cfg2 = load_config(
        env={},
        overrides={
            "mode": "server",
            "bind": "127.0.0.1",
            "port": 0,
            "allowed_npubs": allowed_pub,
            "expected_url": "http://127.0.0.1/api/v1/auth/login",
            "auth_rate_limit_per_min": 1,
            "trust_proxy_headers": True,
            "log_dir": tmp_path,
        },
    )
    srv2 = create_server(cfg2)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    try:
        base = f"http://127.0.0.1:{srv2.server_address[1]}"
        assert _http_req(f"{base}/api/v1/auth/login", "POST", {"X-Forwarded-For": "10.0.0.1"}, b"{}")[0] == 401
        assert _http_req(f"{base}/api/v1/auth/login", "POST", {"X-Forwarded-For": "10.0.0.1"}, b"{}")[0] == 429
        assert _http_req(f"{base}/api/v1/auth/login", "POST", {"X-Forwarded-For": "10.0.0.2"}, b"{}")[0] == 401
    finally:
        srv2.shutdown()
        srv2.server_close()


def test_signed_ingest_push_and_negative_controls(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(
        env={},
        overrides={
            "mode": "local",
            "bind": "127.0.0.1",
            "port": 0,
            "ingest_enabled": True,
            "ingest_rig_tokens": {"rig-1": RIG_TOKEN},
            "ingest_max_body_bytes": 4096,
            "log_dir": log_dir,
        },
    )
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        ingest_url = f"{base}/api/v1/ingest"

        # 1. Non-loopback plaintext HTTP push blocked in collector
        rec = _sample_record(-5)
        rec["rig_id"] = "other-rig"  # test cross-rig spoofing override
        with pytest.raises(ValueError, match="plaintext HTTP push"):
            push_record(rec, "http://example.com/api/v1/ingest", "rig-1", RIG_TOKEN)

        # 2. End-to-end push_record succeeds and forces authenticated rig_id
        res = push_record(rec, ingest_url, "rig-1", RIG_TOKEN)
        assert res == {"ok": True, "rig_id": "rig-1"}

        st, _, raw = _http_req(f"{base}/api/v1/fleet")
        assert st == 200
        fleet = json.loads(raw)
        assert fleet["total_rigs"] == 1
        assert fleet["rigs"][0]["rig_id"] == "rig-1"

        # 3. Signed request negative controls
        body = json.dumps(_sample_record(-5)).encode("utf-8")
        ts = int(time.time())
        nonce = secrets.token_hex(16)
        sig = sign_ingest_payload("rig-1", ts, nonce, body, RIG_TOKEN)
        headers = {
            "Content-Type": "application/json",
            "X-Scruple-Rig": "rig-1",
            "X-Scruple-Timestamp": str(ts),
            "X-Scruple-Nonce": nonce,
            "X-Scruple-Signature": sig,
        }
        # First valid manual send succeeds
        assert _http_req(ingest_url, "POST", headers, body)[0] == 200
        # Exact replay MUST fail 401
        assert _http_req(ingest_url, "POST", headers, body)[0] == 401

        # Stale timestamp
        old_ts = ts - 120
        old_nonce = secrets.token_hex(16)
        old_sig = sign_ingest_payload("rig-1", old_ts, old_nonce, body, RIG_TOKEN)
        assert (
            _http_req(
                ingest_url,
                "POST",
                {**headers, "X-Scruple-Timestamp": str(old_ts), "X-Scruple-Nonce": old_nonce, "X-Scruple-Signature": old_sig},
                body,
            )[0]
            == 401
        )

        # Wrong signature, unknown rig, missing header
        assert _http_req(ingest_url, "POST", {**headers, "X-Scruple-Nonce": secrets.token_hex(16), "X-Scruple-Signature": "0" * 64}, body)[0] == 401
        assert _http_req(ingest_url, "POST", {**headers, "X-Scruple-Rig": "unknown-rig"}, body)[0] == 401
        assert _http_req(ingest_url, "POST", {"Content-Type": "application/json"}, body)[0] == 401

        # Oversized body -> 413
        big_body = b'{"x":"' + (b"a" * 5000) + b'"}'
        assert _http_req(ingest_url, "POST", headers, big_body)[0] == 413
    finally:
        srv.shutdown()
        srv.server_close()


def test_prometheus_metrics_local_and_nostr_auth(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    rec = _sample_record(-5)
    rec["rig_id"] = "rig-1"
    rec["power"] = {"watts": 98.5, "source": "rapl", "hashes_per_watt": 52.8}
    rec["derived"]["hashes_per_watt"] = 52.8
    rec["watch_only"]["ok"] = True
    (log_dir / "rig-1-20261214.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")

    # 1. Local mode open
    cfg_local = load_config(env={}, overrides={"port": 0, "log_dir": log_dir})
    srv_l = create_server(cfg_local)
    t_l = threading.Thread(target=srv_l.serve_forever, daemon=True)
    t_l.start()
    try:
        st, hdrs, raw = _http_req(f"http://127.0.0.1:{srv_l.server_address[1]}/metrics")
        assert st == 200
        assert "text/plain" in {k.lower(): v for k, v in hdrs.items()}["content-type"]
        text = raw.decode("utf-8")
        assert "scruple_fleet_hashrate_hps 5200.0" in text
        assert 'scruple_rig_temp_celsius{rig="rig-1"} 66.5' in text
        assert 'scruple_rig_power_watts{rig="rig-1"} 98.5' in text
        assert "scruple_wallet_mature_xsl 1.25" in text
        assert "xsl1:" not in text
        assert str(tmp_path) not in text
    finally:
        srv_l.shutdown()
        srv_l.server_close()

    # 2. Nostr server mode: Bearer token OR session cookie required
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV_1)
    cfg_srv = load_config(
        env={},
        overrides={
            "mode": "server",
            "bind": "127.0.0.1",
            "port": 0,
            "allowed_npubs": allowed_pub,
            "expected_url": "http://127.0.0.1/api/v1/auth/login",
            "metrics_scrape_token": SCRAPE_TOKEN,
            "log_dir": log_dir,
        },
    )
    srv_s = create_server(cfg_srv)
    cfg_srv.expected_url = f"http://127.0.0.1:{srv_s.server_address[1]}/api/v1/auth/login"
    t_s = threading.Thread(target=srv_s.serve_forever, daemon=True)
    t_s.start()
    try:
        base = f"http://127.0.0.1:{srv_s.server_address[1]}"
        assert _http_req(f"{base}/metrics")[0] == 401
        assert _http_req(f"{base}/metrics", headers={"Authorization": "Bearer wrong-token"})[0] == 401
        assert _http_req(f"{base}/metrics", headers={"Authorization": f"Bearer {SCRAPE_TOKEN}"})[0] == 200

        # Cookie also works
        _, _, c_raw = _http_req(f"{base}/api/v1/auth/challenge", "POST", body=b"")
        chal = json.loads(c_raw)["challenge"]
        login_url = f"{base}/api/v1/auth/login"
        body = json.dumps({"challenge": chal}).encode()
        ev = _make_signed_event(TEST_PRIV_1, login_url, "POST", body, chal)
        b64 = base64.b64encode(json.dumps(ev).encode()).decode()
        st, hdrs, _ = _http_req(login_url, "POST", {"Authorization": f"Nostr {b64}"}, body)
        assert st == 200
        cookie = {k.lower(): v for k, v in hdrs.items()}["set-cookie"].split(";", 1)[0]
        assert _http_req(f"{base}/metrics", headers={"Cookie": cookie})[0] == 200
    finally:
        srv_s.shutdown()
        srv_s.server_close()


def test_cli_gen_token() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "scruple_os", "gen-token"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    tok = proc.stdout.strip()
    assert len(tok) == 64
    assert all(c in "0123456789abcdef" for c in tok)
