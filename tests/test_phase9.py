"""Tests for Phase 9: optional local node RPC settings + minimal UI without node."""

from __future__ import annotations

import base64
import json
import threading
import urllib.request
from pathlib import Path

from scruple_os.collector import CollectorTarget, collect_once
from scruple_os.config import load_config
from scruple_os.server import create_server
from tests.test_server import _make_signed_event, _xonly_pubkey_hex

TEST_PRIV = 0x0000000000000000000000000000000000000000000000000000000000000003
SAMPLE_XSL_ADDR = "xsl1:" + "ab" * 32


def _http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def test_settings_local_node_rpc_persistence_and_ssrf_guards(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg_path = tmp_path / "scruple-os.toml"
    cfg_path.write_text(
        '[server]\nmode = "local"\nbind = "127.0.0.1"\nport = 0\n'
        f'log_dir = "{log_dir}"\n\n[collector]\ntransport = "pool-only"\nrpc_url = ""\n',
        encoding="utf-8",
    )
    cfg = load_config(config_path=cfg_path, env={})
    srv = create_server(cfg, config_path=cfg_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        origin_hdr = {"Origin": base, "Content-Type": "application/json"}

        # Negative controls: reject non-loopback, external explorers, credentials, path traversal
        for bad in (
            {"rpc_url": "http://192.168.1.10:18332"},
            {"rpc_url": "https://explorer.scruple.money"},
            {"rpc_url": "http://user:pass@127.0.0.1:18332"},
            {"rpc_url": "http://127.0.0.1:18332/extra"},
            {"node_data_dir": "../etc"},
            {"node_data_dir": "/tmp/bad\nline"},
        ):
            st, _, _ = _http_req(
                f"{base}/api/v1/settings",
                method="POST",
                headers=origin_hdr,
                body=json.dumps(bad).encode("utf-8"),
            )
            assert st == 400, f"expected 400 for {bad!r}, got {st}"

        # Save valid loopback rpc_url and node_data_dir
        st_ok, _, raw_ok = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers=origin_hdr,
            body=json.dumps(
                {
                    "rpc_url": "http://127.0.0.1:18332",
                    "node_data_dir": "~/scruple/mainnet-data",
                }
            ).encode("utf-8"),
        )
        assert st_ok == 200
        assert json.loads(raw_ok)["persisted"] is True

        st_c, _, raw_c = _http_req(f"{base}/api/v1/config")
        assert st_c == 200
        col_c = json.loads(raw_c)["collector"]
        assert col_c["rpc_url"] == "http://127.0.0.1:18332"
        assert col_c["node_data_dir"] == "~/scruple/mainnet-data"

        # Reload from TOML to verify persistence
        reloaded = load_config(config_path=cfg_path, env={})
        assert reloaded.collector_rpc_url == "http://127.0.0.1:18332"
        assert str(reloaded.collector_node_data_dir) == "~/scruple/mainnet-data"

        # Clear back to pool-only minimal (no local node)
        st_clr, _, _ = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers=origin_hdr,
            body=json.dumps({"rpc_url": "", "node_data_dir": ""}).encode("utf-8"),
        )
        assert st_clr == 200
        reloaded2 = load_config(config_path=cfg_path, env={})
        assert reloaded2.collector_rpc_url == ""
        assert reloaded2.collector_node_data_dir is None
    finally:
        srv.shutdown()
        srv.server_close()


def test_vps_blocks_local_node_settings_and_hides_node_data_dir(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV)
    expected_url = "https://vps.example/api/v1/auth/login"
    cfg = load_config(
        env={},
        overrides={
            "mode": "server",
            "deploy_target": "vps",
            "bind": "127.0.0.1",
            "port": 0,
            "behind_tls": True,
            "allowed_npubs": [allowed_pub],
            "expected_url": expected_url,
            "collector_node_data_dir": Path("/home/alice/scruple/mainnet-data"),
            "log_dir": log_dir,
        },
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        _, _, chal_raw = _http_req(f"{base}/api/v1/auth/challenge", method="POST", body=b"")
        chal = json.loads(chal_raw)["challenge"]
        login_body = json.dumps({"challenge": chal}).encode("utf-8")
        ev = _make_signed_event(TEST_PRIV, expected_url, "POST", login_body, chal)
        b64 = base64.b64encode(json.dumps(ev).encode()).decode()
        st_a, hdrs, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64}"},
            body=login_body,
        )
        assert st_a == 200
        cookie = hdrs["set-cookie"].split(";", 1)[0]

        st_cfg, _, raw_cfg = _http_req(f"{base}/api/v1/config", headers={"Cookie": cookie})
        assert st_cfg == 200
        col_cfg = json.loads(raw_cfg)["collector"]
        assert col_cfg["node_data_dir"] is None
        assert col_cfg["rpc_url"] is None

        st_forb, _, _ = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers={
                "Cookie": cookie,
                "Origin": "https://vps.example",
                "Content-Type": "application/json",
            },
            body=json.dumps({"rpc_url": "http://127.0.0.1:18332"}).encode("utf-8"),
        )
        assert st_forb == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_pool_only_without_and_with_local_node_rpc(tmp_path: Path) -> None:
    fx_no_node = tmp_path / "fx_minimal"
    fx_no_node.mkdir()
    (fx_no_node / "pool_stats.json").write_text(
        json.dumps({"pool_name": "scruple.eu", "network_hashrate_hps": 10_000_000, "height": 2980}),
        encoding="utf-8",
    )
    (fx_no_node / "pool_miner.json").write_text(
        json.dumps(
            {
                "found": True,
                "account": {
                    "address": SAMPLE_XSL_ADDR,
                    "pending_grains": 1_250_000,
                    "paid_grains": 5_000_000,
                },
                "active_workers": [
                    {
                        "worker_name": "win-rig",
                        "hashrate_hps": 850.0,
                        "accepted": 120,
                        "rejected": 0,
                        "uptime_secs": 3600,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    target = CollectorTarget(
        rig_id="pool-fleet",
        transport="pool-only",
        rpc_url="http://127.0.0.1:18332",
        external_apis=True,
        pool_miner_api_enabled=True,
        watch_only_addresses=[SAMPLE_XSL_ADDR],
        log_dir=tmp_path / "logs",
    )
    rec_min = collect_once(target, fixture_dir=fx_no_node)
    assert rec_min["node"]["ok"] is False
    assert rec_min["watch_only"]["ok"] is False
    assert rec_min["node_rpc_endpoint"] is None
    assert rec_min["pool_miner"]["pending_xsl"] == 0.0125

    # Now add local node + watch-only RPC fixture
    fx_with_node = tmp_path / "fx_with_node"
    fx_with_node.mkdir()
    (fx_with_node / "pool_stats.json").write_text((fx_no_node / "pool_stats.json").read_text(), encoding="utf-8")
    (fx_with_node / "pool_miner.json").write_text((fx_no_node / "pool_miner.json").read_text(), encoding="utf-8")
    (fx_with_node / "node_snapshot.json").write_text(
        json.dumps({"ok": True, "height": 2981, "mempool": 1, "peer_count": 5, "network_hashrate_hps": 11_000_000}),
        encoding="utf-8",
    )
    (fx_with_node / "watch_only.json").write_text(
        json.dumps({"ok": True, "configured": True, "mature_xsl": 2.5, "immature_xsl": 0.0, "total_xsl": 2.5, "utxo_count": 3}),
        encoding="utf-8",
    )
    rec_node = collect_once(target, fixture_dir=fx_with_node)
    assert rec_node["node"]["ok"] is True
    assert rec_node["node"]["height"] == 2981
    assert rec_node["watch_only"]["ok"] is True
    assert rec_node["watch_only"]["mature_xsl"] == 2.5
    assert rec_node["node_rpc_endpoint"] == "127.0.0.1:18332"
