"""T3 plug-and-play tests: cwd TOML fallback, init flags, SSRF guards, token hot-reload, D6 unmask."""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from scruple_os import cli
from scruple_os.auth import sign_ingest_payload
from scruple_os.config import ConfigError, load_config, validate_upstream_url
from scruple_os.server import create_server


def _req(base: str, method: str, path: str, body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def _signed_ingest(base: str, rig: str, token: str, record: dict):
    body = json.dumps(record).encode("utf-8")
    ts = int(time.time())
    nonce = secrets.token_hex(16)
    sig = sign_ingest_payload(rig, ts, nonce, body, token)
    req = urllib.request.Request(
        base + "/api/v1/ingest", data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Scruple-Rig": rig, "X-Scruple-Timestamp": str(ts),
            "X-Scruple-Nonce": nonce, "X-Scruple-Signature": sig,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_ssrf_upstream_url_validation() -> None:
    assert validate_upstream_url("https://scruple.eu/api/v1/stats", "x").startswith("https://")
    assert validate_upstream_url("http://127.0.0.1:9000/x", "x").startswith("http://")
    assert validate_upstream_url("http://192.168.1.5:8080/x", "x").startswith("http://")
    assert validate_upstream_url("http://10.0.0.5/x", "x").startswith("http://")
    for bad in (
        "http://example.com/x",
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/",
        "http://[fe80::1]/x",
        "ftp://example.com/x",
        "https://user:pass@example.com/x",
        "http://172.32.0.1/x",
        "",
    ):
        with pytest.raises(ConfigError):
            validate_upstream_url(bad, "x")
    with pytest.raises(ConfigError):
        load_config(env={}, overrides={"chain_board_url": "http://example.com/x"})
    with pytest.raises(ConfigError):
        load_config(env={}, overrides={"collector_pool_api_url": "http://169.254.169.254/x"})


def test_d6_vps_unmask_config_guards(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="only valid when deploy_target = 'vps'"):
        load_config(env={}, overrides={"vps_unmask_addresses": True, "auth_mode": "none", "log_dir": tmp_path})
    with pytest.raises(ConfigError, match="requires auth.mode = 'nostr'"):
        load_config(
            env={},
            overrides={
                "vps_unmask_addresses": True,
                "deploy_target": "vps",
                "mode": "local",
                "unsafe_lan_no_auth": True,
                "log_dir": tmp_path,
            },
        )


def test_cwd_toml_fallback_for_check_config(tmp_path: Path, monkeypatch) -> None:
    cfg_file = tmp_path / "scruple-os.toml"
    cfg_file.write_text('[server]\nmode = "local"\n[storage]\nlog_dir = "data/logs"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    # main() without --config must pick up ./scruple-os.toml
    assert cli.main(["check-config"]) == 0
    # without the cwd file it uses defaults (still exit 0)
    cfg_file.unlink()
    assert cli.main(["check-config"]) == 0


def test_init_flags_roundtrip_and_stdin_token(tmp_path: Path) -> None:
    out = tmp_path / "scruple-os.toml"
    tok_file = tmp_path / "rig.token"
    old_stdin = os.sys.stdin
    class _Stdin:
        def read(self):
            return "z" * 64
    try:
        os.sys.stdin = _Stdin()
        rc = cli.main([
            "init", "--non-interactive", "--target", "umbrel",
            "--rig-id", "rig-1", "--output", str(out),
            "--auth-mode", "none",
            "--pool-api-url", "https://pool.example/api/stats",
            "--push-url", "https://umbrel.example/api/v1/ingest",
            "--push-token-file", str(tok_file),
            "--push-token-stdin",
            "--watch-address", "xsl1:" + "11" * 32,
            "--log-dir", str(tmp_path / "logs"),
        ])
    finally:
        os.sys.stdin = old_stdin
    assert rc == 0
    assert out.is_file()
    assert (tok_file.stat().st_mode & 0o777) == 0o600
    assert tok_file.read_text().strip() == "z" * 64
    text = out.read_text()
    assert 'bind = "0.0.0.0"' in text
    assert 'pool_api_url = "https://pool.example/api/stats"' in text
    assert f'push_token_file = "{tok_file}"' in text
    assert "z" * 64 not in text
    cfg = load_config(config_path=out, env={})
    assert cfg.deploy_target == "umbrel" and cfg.auth_mode == "none" and cfg.unsafe_lan_no_auth is True

    # vps target defaults to Nostr + loopback bind and requires expected URL
    out2 = tmp_path / "vps.toml"
    rc2 = cli.main([
        "init", "--non-interactive", "--target", "vps", "--rig-id", "rig-v",
        "--allowed-npub", "npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266",
        "--expected-url", "https://example.com/api/v1/auth/login",
        "--output", str(out2), "--log-dir", str(tmp_path / "logs"),
    ])
    assert rc2 == 0
    cfg2 = load_config(config_path=out2, env={})
    assert cfg2.deploy_target == "vps" and cfg2.bind == "127.0.0.1" and cfg2.behind_tls is True


def test_token_cli_and_hot_reload_ingest(tmp_path: Path) -> None:
    tok_file = tmp_path / "ingest-tokens.toml"
    cfg = load_config(
        env={},
        overrides={
            "port": 0,
            "log_dir": tmp_path / "logs",
            "mode": "local",
            "auth_mode": "none",
            "deploy_target": "local",
            "ingest_enabled": True,
            "ingest_tokens_file": tok_file,
        },
    )
    srv = create_server(cfg)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        rec = {"collected_at": "2027-01-01T00:00:00Z", "rig_id": "rig-1"}
        # zero tokens -> 404 ingest not configured
        st, _ = _signed_ingest(base, "rig-1", "a" * 40, rec)
        assert st == 404

        # token add creates the file; ingest activates WITHOUT restart
        rc = cli.main(["token", "add", "rig-1", "--file", str(tok_file)])
        assert rc == 0
        assert (tok_file.stat().st_mode & 0o777) == 0o600
        toml_txt = tok_file.read_text()
        token = [l.split("=")[1].strip().strip('"') for l in toml_txt.splitlines() if "rig-1" in l][0]
        st, body = _signed_ingest(base, "rig-1", token, rec)
        assert st == 200, body

        # token list prints lengths, never token values
        import inspect
        # rotation: remove then add new token in the same second/subsecond
        cli.main(["token", "remove", "rig-1", "--file", str(tok_file)])
        st_old, _ = _signed_ingest(base, "rig-1", token, rec)
        assert st_old in (401, 404)
        cli.main(["token", "add", "rig-1", "--file", str(tok_file)])
        new_token = [l.split("=")[1].strip().strip('"') for l in tok_file.read_text().splitlines() if "rig-1" in l][0]
        assert new_token != token
        st_new, body = _signed_ingest(base, "rig-1", new_token, rec)
        assert st_new == 200, body
    finally:
        srv.shutdown()
        srv.server_close()


def test_settings_pool_url_local_only_and_validated(tmp_path: Path) -> None:
    # local server: writable pool_api_url validated
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": tmp_path / "logs", "mode": "local", "auth_mode": "none", "deploy_target": "local"})
    # make settings writable by giving a config file path
    cfg_file = tmp_path / "scruple-os.toml"
    cfg_file.write_text("[server]\nmode = \"local\"\n[storage]\nlog_dir = \"" + str(tmp_path / "logs") + "\"\n", encoding="utf-8")
    cfg = load_config(config_path=cfg_file, env={}, overrides={"port": 0})
    srv = create_server(cfg, config_path=cfg_file)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        st, body = _req(base, "POST", "/api/v1/settings", {"pool_api_url": "https://pool.example/stats"})
        assert st == 200, body
        st_bad, body = _req(base, "POST", "/api/v1/settings", {"pool_api_url": "http://example.com/x"})
        assert st_bad == 400 and "http" in body.lower()
    finally:
        srv.shutdown()
        srv.server_close()

    # vps target: unauthenticated settings request must 401 before any pool write
    vps_cfg = tmp_path / "vps.toml"
    vps_cfg.write_text(
        '[server]\nmode = "server"\ndeploy_target = "vps"\nbehind_tls = true\n'
        '[storage]\nlog_dir = "' + str(tmp_path / "logs3") + '"\n'
        '[auth]\nmode = "nostr"\n'
        'allowed_npubs = ["npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266"]\n'
        'expected_url = "https://example.com/api/v1/auth/login"\n', encoding="utf-8")
    cfg3 = load_config(config_path=vps_cfg, env={}, overrides={"port": 0})
    srv3 = create_server(cfg3, config_path=vps_cfg)
    threading.Thread(target=srv3.serve_forever, daemon=True).start()
    base3 = f"http://127.0.0.1:{srv3.server_address[1]}"
    try:
        # unauthenticated -> 401 before pool check; verify guard source via vps settings route path is covered by auth
        st3, _ = _req(base3, "POST", "/api/v1/settings", {"pool_api_url": "https://pool.example/stats"})
        assert st3 == 401
    finally:
        srv3.shutdown()
        srv3.server_close()


def test_custom_chain_and_richlist_fetcher_urls(tmp_path: Path, monkeypatch) -> None:
    import scruple_os.server as srv_mod

    calls = {}

    def fake_chain(url=None, **kw):
        calls["chain"] = url
        raise RuntimeError("stubbed chain")

    def fake_rl(url=None, **kw):
        calls["rl"] = url
        raise RuntimeError("stubbed rl")

    monkeypatch.setattr(srv_mod, "fetch_upstream", fake_chain)
    monkeypatch.setattr(srv_mod, "fetch_upstream_richlist", fake_rl)
    cfg = load_config(
        env={},
        overrides={
            "port": 0,
            "log_dir": tmp_path / "logs",
            "mode": "local",
            "auth_mode": "none",
            "chain_board_url": "https://boards.example/api/snapshot",
            "richlist_url": "https://rl.example/data/richlist.json",
        },
    )
    srv = create_server(cfg)
    try:
        try:
            srv.chain_board.fetcher()
        except RuntimeError:
            pass
        try:
            srv.rich_list.fetcher()
        except RuntimeError:
            pass
        assert calls["chain"] == "https://boards.example/api/snapshot"
        assert calls["rl"] == "https://rl.example/data/richlist.json"
    finally:
        srv.server_close()


def _xonly_pubkey_hex(priv: int) -> str:
    from scruple_os.crypto import _point_mul, _SECP_G
    pt = _point_mul(priv, _SECP_G)
    assert pt is not None
    return pt[0].to_bytes(32, "big").hex()


def _bip340_sign(priv: int, msg32: bytes) -> str:
    from scruple_os.crypto import _point_mul, _SECP_G, _SECP_N, _SECP_P, _tagged_hash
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


def _signed_event(priv: int, url: str, method: str, body_bytes: bytes, challenge: str) -> dict:
    import hashlib, time as _time
    from scruple_os.crypto import nostr_event_id
    pubkey = _xonly_pubkey_hex(priv)
    payload_hash = hashlib.sha256(body_bytes).hexdigest()
    ev = {
        "pubkey": pubkey, "created_at": int(_time.time()), "kind": 27235,
        "tags": [["u", url], ["method", method], ["payload", payload_hash], ["challenge", challenge]],
        "content": "",
    }
    ev_id = nostr_event_id(ev)
    ev["id"] = ev_id
    ev["sig"] = _bip340_sign(priv, bytes.fromhex(ev_id))
    return ev


def _http_raw(base: str, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    req = urllib.request.Request(base + path, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode()


def test_d6_vps_unmask_ram_only_and_authenticated_only(tmp_path: Path) -> None:
    """D6: per_address captured only when flag true, never in JSONL, served only to auth session."""
    import base64
    TEST_PRIV_1 = 0x0000000000000000000000000000000000000000000000000000000000000003
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV_1)
    log_dir = tmp_path / "logs"
    cfg = load_config(
        env={},
        overrides={
            "port": 0, "log_dir": log_dir, "mode": "server", "deploy_target": "vps",
            "auth_mode": "nostr", "allowed_npubs": [allowed_pub],
            "expected_url": "http://127.0.0.1:9/api/v1/auth/login",
            "behind_tls": False, "ingest_enabled": True,
            "ingest_rig_tokens": {"rig-v": "v" * 40}, "vps_unmask_addresses": True,
        },
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    cfg.expected_url = f"http://127.0.0.1:{port}/api/v1/auth/login"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    try:
        rec = {
            "collected_at": "2027-01-01T00:00:00Z", "rig_id": "rig-v",
            "watch_only": {
                "ok": True, "masked": False,
                "addresses": ["xsl1:" + "ab" * 32],
                "per_address": [{"address": "xsl1:" + "ab" * 32, "hash": "ab" * 32, "balance_grains": 5, "utxos": 1, "version": 1}],
                "mature_grains": 5, "total_grains": 5, "utxo_count": 1,
            },
            "node": {"height": 100},
        }
        st, body = _signed_ingest(base, "rig-v", "v" * 40, rec)
        assert st == 200, body
        files = list(log_dir.glob("*.jsonl"))
        assert files
        raw = files[0].read_text()
        assert ("ab" * 32) not in raw and "per_address" not in raw

        st_u, body_u = _req(base, "GET", "/api/v1/state")
        assert st_u == 401 and ("ab" * 32) not in body_u

        st_c, _, raw_c = _http_raw(base, "POST", "/api/v1/auth/challenge", body=b"")
        assert st_c == 200, raw_c
        chal = json.loads(raw_c)["challenge"]
        login_body = json.dumps({"challenge": chal}).encode("utf-8")
        ev = _signed_event(TEST_PRIV_1, cfg.expected_url, "POST", login_body, chal)
        auth_hdr = "Nostr " + base64.b64encode(json.dumps(ev).encode()).decode()
        st_l, hdrs_l, raw_l = _http_raw(
            base, "POST", "/api/v1/auth/login", body=login_body,
            headers={"Authorization": auth_hdr, "Content-Type": "application/json"},
        )
        assert st_l == 200, raw_l
        cookie = hdrs_l.get("set-cookie", "").split(";", 1)[0]
        assert cookie.startswith("scruple_sid=")
        st_s, body_s = _req(base, "GET", "/api/v1/state", headers={"Cookie": cookie})
        assert st_s == 200, body_s
        wo = json.loads(body_s).get("watch_only") or {}
        assert wo.get("per_address") and wo["per_address"][0]["address"] == "xsl1:" + "ab" * 32
    finally:
        srv.shutdown()
        srv.server_close()
