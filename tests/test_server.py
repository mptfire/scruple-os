"""End-to-end HTTP server and NIP-98 authentication tests."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from scruple_os.config import load_config
from scruple_os.crypto import (
    _SECP_G,
    _SECP_N,
    _SECP_P,
    _point_mul,
    _tagged_hash,
    nostr_event_id,
)
from scruple_os.server import create_server

# Deterministic test private keys (never used outside unit tests)
TEST_PRIV_1 = 0x0000000000000000000000000000000000000000000000000000000000000003
TEST_PRIV_2 = 0x0000000000000000000000000000000000000000000000000000000000000007


def _xonly_pubkey_hex(priv: int) -> str:
    pt = _point_mul(priv, _SECP_G)
    assert pt is not None
    return pt[0].to_bytes(32, "big").hex()


def _bip340_sign(priv: int, msg32: bytes) -> str:
    """Pure-Python deterministic BIP-340 signer for unit tests."""
    pt = _point_mul(priv, _SECP_G)
    assert pt is not None
    d = priv if (pt[1] % 2 == 0) else (_SECP_N - priv)
    px_bytes = pt[0].to_bytes(32, "big")
    aux = b"\x00" * 32
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    rand = _tagged_hash("BIP0340/nonce", t + px_bytes + msg32)
    k0 = int.from_bytes(rand, "big") % _SECP_N
    assert k0 != 0
    r_pt = _point_mul(k0, _SECP_G)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (_SECP_N - k0)
    rx_bytes = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx_bytes + px_bytes + msg32), "big") % _SECP_N
    s = (k + e * d) % _SECP_N
    assert r_pt[0] < _SECP_P
    return (rx_bytes + s.to_bytes(32, "big")).hex()


def _make_signed_event(
    priv: int,
    url: str,
    method: str,
    body_bytes: bytes,
    challenge: str,
    created_at: int | None = None,
    tags_override: list[list[str]] | None = None,
) -> dict[str, Any]:
    pubkey = _xonly_pubkey_hex(priv)
    payload_hash = hashlib.sha256(body_bytes).hexdigest()
    tags = (
        tags_override
        if tags_override is not None
        else [
            ["u", url],
            ["method", method],
            ["payload", payload_hash],
            ["challenge", challenge],
        ]
    )
    ev: dict[str, Any] = {
        "pubkey": pubkey,
        "created_at": int(time.time()) if created_at is None else created_at,
        "kind": 27235,
        "tags": tags,
        "content": "",
    }
    ev_id = nostr_event_id(ev)
    ev["id"] = ev_id
    ev["sig"] = _bip340_sign(priv, bytes.fromhex(ev_id))
    return ev


def _sample_record(ts_offset: int = -10) -> dict[str, Any]:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ts_offset))
    return {
        "schema_version": 1,
        "collected_at": ts,
        "host": "test-rig",
        "reachable": True,
        "window": {"start_hour": 8, "end_hour": 22, "in_window": True},
        "host_health": {
            "hugepages_total": 2100,
            "hugepages_free": 932,
            "governor": "performance",
            "tctl_c": 66.5,
            "tccd_c": 65.0,
            "loadavg_1m": 8.0,
            "cpu_mhz_avg": 3800.0,
            "config_regression": False,
            "config_regression_reasons": [],
        },
        "miners": {
            "mode": "xsl-solo",
            "solo": {"active": True, "hashrate_hps": 5200.0, "height": 2950, "threads": 8, "total_hashes": 123456},
            "pool": {"active": False, "accepted": None, "rejected": None, "pending_xsl": None},
        },
        "node": {"ok": True, "height": 2950, "network_hashrate_hps": 10000000},
        "pool_api": {"ok": True, "pool_name": "scruple.eu", "randomx_epoch": 1},
        "watch_only": {"mature_xsl": 1.25, "immature_xsl": 0.0, "masked_address": "xsl1:abab...abab"},
        "derived": {"total_hashrate_hps": 5200.0, "mining_active": True, "blocks_found_total": 1, "net_share_pct": 0.052},
        "parse_warnings": [],
    }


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


@pytest.fixture()
def log_dir(tmp_path: Path) -> Path:
    d = tmp_path / "logs"
    d.mkdir()
    day = time.strftime("%Y%m%d", time.gmtime())
    p = d / f"xsl-{day}.jsonl"
    lines = [json.dumps(_sample_record(-120)), json.dumps(_sample_record(-10))]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


def test_local_mode_endpoints_and_headers(log_dir: Path) -> None:
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir})
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        st, hdrs, raw = _http_req(f"{base}/")
        assert st == 200
        assert b"SCRUPLE" in raw
        hdrs_l = {k.lower(): v for k, v in hdrs.items()}
        assert hdrs_l["x-frame-options"] == "DENY"
        assert hdrs_l["x-content-type-options"] == "nosniff"
        assert hdrs_l["referrer-policy"] == "no-referrer"
        assert "content-security-policy" in hdrs_l

        st, _, raw = _http_req(f"{base}/api/v1/auth/status")
        assert st == 200
        assert json.loads(raw)["auth_required"] is False

        st, _, raw = _http_req(f"{base}/api/v1/state")
        assert st == 200
        data = json.loads(raw)
        assert data["host"] == "test-rig"
        assert "source" not in data["fresh"]

        st, _, raw = _http_req(f"{base}/api/v1/history?hours=6")
        assert st == 200
        hist_payload = json.loads(raw)
        assert len(hist_payload["points"]) == 2
        assert hist_payload["summary"]["count"] == 2
        assert hist_payload["summary"]["peak_hps"] == 5200.0

        st, _, raw = _http_req(f"{base}/api/v1/fleet")
        assert st == 200
        fleet = json.loads(raw)
        assert fleet["total_rigs"] == 1
        assert fleet["rigs"][0]["rig_id"] == "test-rig"

        st, _, raw = _http_req(f"{base}/api/v1/rig/test-rig")
        assert st == 200
        assert json.loads(raw)["rig_id"] == "test-rig"

        st, _, _ = _http_req(f"{base}/api/v1/rig/bad%2Fid")
        assert st == 400

        st, _, _ = _http_req(f"{base}/api/v1/rig/nonexistent")
        assert st == 404

        st, _, raw = _http_req(f"{base}/api/v1/wallet")
        assert st == 200
        assert "mature_xsl" in json.loads(raw)

        st, _, raw = _http_req(f"{base}/api/v1/health")
        assert st == 200
        assert json.loads(raw)["ok"] is True

        for bad in ("NaN", "inf", "-1", "9999", "abc"):
            st, _, _ = _http_req(f"{base}/api/v1/history?hours={bad}")
            assert st == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_nostr_server_mode_auth_and_negative_controls(log_dir: Path) -> None:
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV_1)
    expected_url = "https://example.com/scruple/api/v1/auth/login"
    cfg = load_config(
        env={},
        overrides={
            "mode": "server",
            "deploy_target": "vps",
            "bind": "127.0.0.1",
            "port": 0,
            "base_path": "/scruple",
            "behind_tls": True,
            "allowed_npubs": allowed_pub,
            "expected_url": expected_url,
            "log_dir": log_dir,
        },
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}/scruple"

        # 1. Unauthenticated endpoints blocked
        for protected in ("/api/v1/state", "/api/v1/fleet", "/api/v1/wallet", "/api/v1/rig/test-rig"):
            st, _, raw = _http_req(f"{base}{protected}")
            assert st == 401
        generic_err = json.loads(raw)
        assert generic_err == {"ok": False, "error": "unauthorized"}

        # 2. Challenge does not leak whitelist
        st, _, raw = _http_req(f"{base}/api/v1/auth/challenge", method="POST", body=b"")
        assert st == 200
        chal_data = json.loads(raw)
        assert "whitelist" not in chal_data
        chal = chal_data["challenge"]
        login_body = json.dumps({"challenge": chal}).encode("utf-8")

        # 3. Negative controls before valid login (without consuming valid challenge)
        # Wrong pubkey (not in allowlist)
        ev_wrong_key = _make_signed_event(TEST_PRIV_2, expected_url, "POST", login_body, chal)
        b64_wk = base64.b64encode(json.dumps(ev_wrong_key).encode()).decode()
        st, _, raw = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64_wk}"},
            body=login_body,
        )
        assert st == 401
        assert json.loads(raw) == generic_err

        # Wrong u tag
        ev_bad_u = _make_signed_event(TEST_PRIV_1, "https://evil.com/login", "POST", login_body, chal)
        st, _, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {base64.b64encode(json.dumps(ev_bad_u).encode()).decode()}"},
            body=login_body,
        )
        assert st == 401

        # Wrong method tag (GET) & missing method tag
        for bad_tags in (
            [["u", expected_url], ["method", "GET"], ["payload", hashlib.sha256(login_body).hexdigest()], ["challenge", chal]],
            [["u", expected_url], ["payload", hashlib.sha256(login_body).hexdigest()], ["challenge", chal]],
        ):
            ev_bm = _make_signed_event(TEST_PRIV_1, expected_url, "POST", login_body, chal, tags_override=bad_tags)
            st, _, _ = _http_req(
                f"{base}/api/v1/auth/login",
                method="POST",
                headers={"Authorization": f"Nostr {base64.b64encode(json.dumps(ev_bm).encode()).decode()}"},
                body=login_body,
            )
            assert st == 401

        # Wrong payload hash
        ev_bp = _make_signed_event(TEST_PRIV_1, expected_url, "POST", b'{"challenge":"other"}', chal)
        st, _, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {base64.b64encode(json.dumps(ev_bp).encode()).decode()}"},
            body=login_body,
        )
        assert st == 401

        # Stale timestamp (>60s)
        ev_stale = _make_signed_event(
            TEST_PRIV_1, expected_url, "POST", login_body, chal, created_at=int(time.time()) - 120
        )
        st, _, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {base64.b64encode(json.dumps(ev_stale).encode()).decode()}"},
            body=login_body,
        )
        assert st == 401

        # Tampered signature
        ev_tamper = _make_signed_event(TEST_PRIV_1, expected_url, "POST", login_body, chal)
        ev_tamper["sig"] = ("0" if ev_tamper["sig"][0] != "0" else "1") + ev_tamper["sig"][1:]
        st, _, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {base64.b64encode(json.dumps(ev_tamper).encode()).decode()}"},
            body=login_body,
        )
        assert st == 401

        # 4. Valid NIP-98 login
        ev_ok = _make_signed_event(TEST_PRIV_1, expected_url, "POST", login_body, chal)
        b64_ok = base64.b64encode(json.dumps(ev_ok).encode()).decode()
        st, hdrs, raw = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64_ok}"},
            body=login_body,
        )
        assert st == 200
        assert json.loads(raw)["authenticated"] is True
        set_cookie = {k.lower(): v for k, v in hdrs.items()}["set-cookie"]
        assert "HttpOnly" in set_cookie
        assert "SameSite=Strict" in set_cookie
        assert "Secure" in set_cookie
        assert "Path=/scruple/" in set_cookie
        cookie_pair = set_cookie.split(";", 1)[0]

        # 5. Replay of the exact same signed login event MUST fail (single-use challenge)
        st, _, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64_ok}"},
            body=login_body,
        )
        assert st == 401

        # 6. Cookie grants access to state, fleet, rig, wallet, and history
        st, _, raw = _http_req(f"{base}/api/v1/state", headers={"Cookie": cookie_pair})
        assert st == 200
        assert json.loads(raw)["host"] == "test-rig"

        st, _, raw = _http_req(f"{base}/api/v1/fleet", headers={"Cookie": cookie_pair})
        assert st == 200
        assert json.loads(raw)["total_rigs"] == 1

        st, _, raw = _http_req(f"{base}/api/v1/rig/test-rig", headers={"Cookie": cookie_pair})
        assert st == 200

        st, _, _ = _http_req(f"{base}/api/v1/wallet", headers={"Cookie": cookie_pair})
        assert st == 200

        st, _, _ = _http_req(f"{base}/api/v1/history?hours=6&rig=test-rig", headers={"Cookie": cookie_pair})
        assert st == 200

        # 7. Logout revokes session
        st, _, _ = _http_req(f"{base}/api/v1/auth/logout", method="POST", headers={"Cookie": cookie_pair}, body=b"")
        assert st == 200

        st, _, _ = _http_req(f"{base}/api/v1/state", headers={"Cookie": cookie_pair})
        assert st == 401
    finally:
        srv.shutdown()
        srv.server_close()
