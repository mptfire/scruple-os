"""Phase 6 tests: Settings API + TOML persistence, Refresh + no-cache, and pool-only mode."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import threading
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

from scruple_os.collector import (
    CollectorTarget,
    append_jsonl,
    collect_once,
    detect_local_node_data_dir,
)
from scruple_os.config import ConfigError, load_config
from scruple_os.server import create_server
from scruple_os.storage import fleet_snapshot

TEST_PRIV = 0x0000000000000000000000000000000000000000000000000000000000000003
SAMPLE_ADDR_1 = "xsl1:" + ("ab" * 32)
SAMPLE_ADDR_2 = "xsl1:1111111111111111111111111111111111111111111111111111111111111111"
SAMPLE_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"


def _http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def test_settings_persistence_validation_and_nostr_auth(tmp_path: Path) -> None:
    from tests.test_server import _make_signed_event, _xonly_pubkey_hex

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    toml_path = tmp_path / "scruple-os.toml"
    toml_path.write_text(
        f"""# Keep comment
[server]
mode = "server"
deploy_target = "local"
bind = "127.0.0.1"
port = 8787
behind_tls = true

[storage]
log_dir = "{log_dir}"

[auth]
mode = "nostr"
allowed_npubs = ["{_xonly_pubkey_hex(TEST_PRIV)}"]
expected_url = "https://dash.example/api/v1/auth/login"

[watch_only]
enabled = true
mask_addresses = true
addresses = ["{SAMPLE_ADDR_1}"]

[collector]
rig_id = "rig-1"
transport = "ssh"
ssh_host = "rig-1"
pool_miner_api_enabled = false
""",
        encoding="utf-8",
    )

    cfg = load_config(config_path=toml_path, overrides={"port": 0})
    srv = create_server(cfg, config_path=toml_path)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # 1. Unauthenticated /api/v1/settings and /api/v1/refresh rejected
        st, _, _ = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=b"{}",
        )
        assert st == 401
        st, _, _ = _http_req(f"{base}/api/v1/refresh", method="POST", body=b"")
        assert st == 401

        # 2. Check no-store Cache-Control on / and /static/app.js
        st, hdrs, _ = _http_req(f"{base}/")
        assert st == 200 and hdrs.get("cache-control") == "no-store"
        st, hdrs, _ = _http_req(f"{base}/static/app.js")
        assert st == 200 and hdrs.get("cache-control") == "no-store"

        # 3. Sign in with NIP-98
        _, _, chal_raw = _http_req(f"{base}/api/v1/auth/challenge", method="POST", body=b"")
        chal = json.loads(chal_raw)["challenge"]
        login_body = json.dumps({"challenge": chal}).encode("utf-8")
        ev = _make_signed_event(TEST_PRIV, "https://dash.example/api/v1/auth/login", "POST", login_body, chal)
        b64 = base64.b64encode(json.dumps(ev).encode()).decode()
        st, hdrs, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64}"},
            body=login_body,
        )
        assert st == 200
        cookie = hdrs["set-cookie"].split(";", 1)[0]

        # 4. Negative controls: reject nsec1, reject unknown non-editable keys (ssh_host, bind, allowed_npubs)
        for bad_payload in (
            {"watch_only_addresses": [SAMPLE_NSEC]},
            {"watch_only_addresses": ["xsl1invalid"]},
            {"ssh_host": "evil.host"},
            {"bind": "0.0.0.0"},
            {"allowed_npubs": ["bad"]},
        ):
            st, _, _ = _http_req(
                f"{base}/api/v1/settings",
                method="POST",
                headers={"Cookie": cookie, "Content-Type": "application/json"},
                body=json.dumps(bad_payload).encode("utf-8"),
            )
            assert st == 400

        # 5. Valid save: keep masked existing address + add SAMPLE_ADDR_2, enable pool tracking + set watts/schedule
        _, _, cfg_before = _http_req(f"{base}/api/v1/config", headers={"Cookie": cookie})
        masked_addr_1 = json.loads(cfg_before)["watch_only"]["addresses"][0]
        assert masked_addr_1 != SAMPLE_ADDR_1

        update_payload = {
            "watch_only_addresses": [masked_addr_1, SAMPLE_ADDR_2],
            "watch_only_mask_addresses": False,
            "pool_miner_api_enabled": True,
            "window_start_hour": 0,
            "window_end_hour": 24,
            "rated_tdp_watts": 125.0,
        }
        st, _, res_raw = _http_req(
            f"{base}/api/v1/settings",
            method="POST",
            headers={"Cookie": cookie, "Content-Type": "application/json"},
            body=json.dumps(update_payload).encode("utf-8"),
        )
        assert st == 200
        assert json.loads(res_raw) == {"ok": True, "persisted": True}

        # Verify persisted TOML round-trips cleanly and keeps comments/unrelated sections
        written = toml_path.read_text(encoding="utf-8")
        assert "# Keep comment" in written
        parsed = tomllib.loads(written)
        assert parsed["server"]["deploy_target"] == "local"
        assert parsed["collector"]["ssh_host"] == "rig-1"
        assert parsed["collector"]["pool_miner_api_enabled"] is True
        assert parsed["collector"]["external_apis"] is True
        assert parsed["collector"]["rated_tdp_watts"] == 125.0
        assert parsed["watch_only"]["mask_addresses"] is False
        assert parsed["watch_only"]["addresses"] == [SAMPLE_ADDR_1, SAMPLE_ADDR_2]
    finally:
        srv.shutdown()
        srv.server_close()


def test_refresh_endpoint_local_trigger_and_vps_noop(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"log_dir": log_dir, "port": 0})
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        fake_rec = {
            "schema_version": 2,
            "rig_id": "fedora",
            "collected_at": "2026-12-14T16:55:00Z",
            "host": "fedora",
            "derived": {"total_hashrate_hps": 1200.0, "mining_active": True},
        }
        with mock.patch("scruple_os.server.collect_once", return_value=fake_rec) as patched:
            st, _, raw = _http_req(f"{base}/api/v1/refresh", method="POST", body=b"")
            assert st == 200
            assert patched.called
        assert json.loads(raw) == {"ok": True, "collected": True, "collected_at": "2026-12-14T16:55:00Z"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_pool_only_transport_mode_and_no_double_count(tmp_path: Path) -> None:
    cfg = load_config(
        env={},
        overrides={
            "log_dir": tmp_path,
            "collector_rig_id": "mypool",
            "collector_transport": "pool-only",
            "watch_only_addresses": [SAMPLE_ADDR_1],
            "collector_pool_miner_api_enabled": True,
            "collector_rated_tdp_watts": 65.0,
        },
    )
    assert cfg.collector_transport == "pool-only"

    with pytest.raises(ConfigError):
        load_config(env={}, overrides={"log_dir": tmp_path, "collector_transport": "invalid"})

    fdir = tmp_path / "fixture"
    fdir.mkdir()
    (fdir / "pool_stats.json").write_text(
        json.dumps({"pool_name": "scruple.eu", "height": 2960, "network_hashrate_hps": 10_000_000}),
        encoding="utf-8",
    )
    (fdir / "pool_miner.json").write_text(
        json.dumps(
            {
                "found": True,
                "account": {"pending_grains": 500000, "paid_grains": 1000000, "accepted_shares": 100, "rejected_shares": 0},
                "active_workers": [{"worker_name": "win-worker-1", "reported_hps": 815.0, "connected_secs": 1200}],
                "worker_totals": [{"worker_name": "win-worker-1", "accepted_shares": 100, "rejected_shares": 0}],
            }
        ),
        encoding="utf-8",
    )

    log_dir = tmp_path / "logs"
    target = CollectorTarget(
        rig_id="mypool",
        transport="pool-only",
        log_dir=log_dir,
        watch_only_addresses=[SAMPLE_ADDR_1],
        rated_tdp_watts=65.0,
    )
    with mock.patch("scruple_os.collector.run_host_collect") as no_ssh:
        rec = collect_once(target, fixture_dir=fdir)
        assert not no_ssh.called

    assert rec["collector_transport"] == "pool-only"
    assert rec["derived"]["mining_active"] is True
    assert rec["derived"]["total_hashrate_hps"] == 815.0
    assert rec["miners"]["mode"] == "xsl-pool"
    assert rec["workers"][0]["worker_id"] == "win-worker-1"
    append_jsonl(log_dir, rec)

    fl = fleet_snapshot(log_dir, stale_after_secs=999999999)
    assert fl["active_rigs"] == 1
    assert fl["active_workers"] == 1
    # Must NOT double-count 815 + 815!
    assert fl["total_hashrate_hps"] == 815.0


def test_local_node_data_dir_autodetect_and_pool_only_init_and_agent_docs(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    cookie_dir = fake_home / "scruple" / "mainnet-data"
    cookie_dir.mkdir(parents=True)
    (cookie_dir / ".cookie").write_text("dummy-cookie", encoding="utf-8")
    assert detect_local_node_data_dir(home=fake_home) == cookie_dir

    out_toml = tmp_path / "pool-only.toml"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "scruple_os",
            "init",
            "--non-interactive",
            "--target",
            "local",
            "--transport",
            "pool-only",
            "--rig-id",
            "pool-fleet",
            "--watch-address",
            SAMPLE_ADDR_1,
            "--log-dir",
            str(tmp_path / "logs"),
            "--output",
            str(out_toml),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cfg = load_config(config_path=out_toml, env={})
    assert cfg.collector_transport == "pool-only"
    assert cfg.collector_pool_miner_api_enabled is True
    assert cfg.collector_external_apis is True
    assert cfg.watch_only_addresses == [SAMPLE_ADDR_1]

    agent_doc = (Path(__file__).resolve().parents[1] / "AGENT_SETUP.md").read_text(encoding="utf-8")
    for required in ("pool-only", "ssh", "umbrel", "start9", "vps", "Hard Agent Safety Rules"):
        assert required in agent_doc
    for leak in ("192.168." + "8.", "fire" + "wisp.de", "gaming" + "rig", SAMPLE_NSEC):
        assert leak not in agent_doc
