"""Phase 5 security audit, telemetry, and UI declutter verification tests."""

from __future__ import annotations

import base64
import datetime as dt
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from scruple_os.auth import sign_ingest_payload
from scruple_os.collector import (
    CollectorTarget,
    append_jsonl,
    build_collect_script,
    build_record,
    cherry_pick_pool_miner,
    collect_once,
    fetch_ssh_rpc_snapshots,
    pool_miner_api_url,
)
from scruple_os.config import load_config
from scruple_os.server import create_server
from scruple_os.storage import fleet_snapshot, rig_latest, scrub_record_for_vps

TEST_PRIV = 0x0000000000000000000000000000000000000000000000000000000000000003
SAMPLE_XSL_ADDR = "xsl1:" + ("ab" * 32)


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


def test_strict_csp_and_external_app_js(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir})
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        st, hdrs, raw = _http_req(f"{base}/")
        assert st == 200
        csp = hdrs["content-security-policy"]
        assert "script-src 'self';" in csp
        assert "style-src 'self';" in csp
        assert "'unsafe-inline'" not in csp
        assert b'<script src="static/app.js"></script>' in raw

        st, hdrs, js_raw = _http_req(f"{base}/static/app.js")
        assert st == 200
        assert "application/javascript" in hdrs["content-type"]
        assert b"api/v1/config" in js_raw

        st, hdrs, cfg_raw = _http_req(f"{base}/api/v1/config")
        assert st == 200
        cfg_json = json.loads(cfg_raw)
        assert cfg_json["ok"] is True
        assert cfg_json["server"]["mode"] == "local"
        assert "ingest_rig_tokens" not in cfg_json
    finally:
        srv.shutdown()
        srv.server_close()


def test_collect_script_scrubs_execstart_and_record_includes_real_metrics() -> None:
    script = build_collect_script(["scruple-miner", "scruple-node"])
    assert "===CPUMODEL===" in script
    assert "===LANIP===" in script
    # Never print raw execs on stdout
    assert "$execs" in script
    assert 'printf "%s|%s|%s|%s' not in script
    assert "threads=%s;pool_scheme=%s;payout=%s;no_listen=%s;uptime_secs=%s" in script

    host_raw = f"""===HOSTNAME===
rig-1
===TIME_LOCAL===
14
===LANIP===
192.0.2.20
===CPUMODEL===
Generic 8-Core CPU
===UNITS===
scruple-miner|active|enabled|threads=12;pool_scheme=;payout={SAMPLE_XSL_ADDR};no_listen=0;uptime_secs=5400
scruple-node|active|enabled|threads=;pool_scheme=;payout=;no_listen=1;uptime_secs=9000
===MEMINFO===
MemTotal:       65000000 kB
MemAvailable:   55000000 kB
HugePages_Total:    2100
HugePages_Free:      932
===GOVERNORS===
performance
===CPUMHZ===
3850.00
===LOADAVG===
12.50 12.10 11.90 13/800 999
===HWMON===
temp|k10temp|temp1_input|Tctl|68000
===RAPL===
rapl|100000000|1000000000|130000000|1250000000
===SOLO_JOURNAL===
1797260000.0 [miner] height=2950 hashrate=4350.0 H/s total_hashes=500000000 blocks_found=1
===POOL_JOURNAL===
===END===
"""
    target = CollectorTarget(
        rig_id="rig-1",
        window_start_hour=8,
        window_end_hour=22,
        watch_only_addresses=[SAMPLE_XSL_ADDR],
        mask_addresses=False,
    )
    rec = build_record(
        target=target,
        host_raw=host_raw,
        node_snap={"ok": True, "height": 2950, "network_hashrate_hps": 10_000_000},
        now_utc=dt.datetime(2026, 12, 14, 15, 0, 0, tzinfo=dt.timezone.utc),
    )
    assert rec["lan_ip"] == "192.0.2.20"
    assert rec["node_rpc_endpoint"] == "127.0.0.1:18332"
    assert rec["payout_address"] == SAMPLE_XSL_ADDR
    assert rec["uptime_secs"] == 5400
    assert rec["host_health"]["cpu_model"] == "Generic 8-Core CPU"
    assert rec["power"]["watts"] == 120.0
    assert rec["power"]["kwh_day_est"] == pytest.approx(1.68, abs=0.01)
    assert rec["workers"][0]["uptime_secs"] == 5400
    assert rec["node_posture"]["outbound_only"] is True
    assert "exec_args" not in json.dumps(rec)
    # Electricity usage only: zero cost/currency fields
    assert "cost" not in json.dumps(rec).lower()


def test_ssh_rpc_preserves_tilde_and_fetches_without_local_cookie(tmp_path: Path) -> None:
    cfg = load_config(
        env={},
        overrides={
            "log_dir": tmp_path,
            "collector_transport": "ssh",
            "collector_ssh_host": "rig-1",
            "collector_node_data_dir": "~/scruple/mainnet-data",
        },
    )
    assert str(cfg.collector_node_data_dir) == "~/scruple/mainnet-data"

    target = CollectorTarget(
        rig_id="rig-1",
        transport="ssh",
        ssh_host="rig-1",
        node_data_dir=Path("~/scruple/mainnet-data"),
        watch_only_addresses=[SAMPLE_XSL_ADDR],
        mask_addresses=True,
    )
    fake_payload = json.dumps(
        {
            "info": {
                "network": "mainnet",
                "height": 2951,
                "next_target_bits": "0x1d01529d",
                "connected_peers": 6,
                "coinbase_maturity": 24,
                "block_reward": 100_000_000,
            },
            "mempool": {"count": 2, "bytes": 450},
            "headers": [
                {"height": 2950, "timestamp": 1797260000},
                {"height": 2951, "timestamp": 1797260300},
            ],
            "utxos": [
                {"outpoint": {"height": 2930}, "utxo": {"is_coinbase": True, "output": {"amount": 100_000_000}}, "mature": False}
            ],
            "history": [],
        }
    )
    with mock.patch("scruple_os.collector._run_ssh_stdin", return_value=fake_payload) as patched:
        node_snap, watch_only = fetch_ssh_rpc_snapshots(target)
        assert patched.called
    assert node_snap is not None and node_snap["height"] == 2951
    assert node_snap["avg_block_time_secs"] == 300.0
    assert watch_only is not None and watch_only["immature_xsl"] == 1.0
    assert watch_only["masked"] is True
    assert watch_only["masked_address"] != SAMPLE_XSL_ADDR


def test_vps_scrubber_ingest_and_api_reads_and_config_auth(tmp_path: Path) -> None:
    from tests.test_server import _make_signed_event, _xonly_pubkey_hex

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    rig_token = "a" * 40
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
            "allowed_npubs": allowed_pub,
            "expected_url": expected_url,
            "ingest_enabled": True,
            "ingest_rig_tokens": {"rig-alpha": rig_token},
            "watch_only_mask_addresses": False,  # VPS must still enforce masking & scrub!
            "watch_only_addresses": [SAMPLE_XSL_ADDR],
            "log_dir": log_dir,
        },
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        # Unauthenticated /api/v1/config rejected
        st, _, _ = _http_req(f"{base}/api/v1/config")
        assert st == 401

        # Ingest sensitive record -> must scrub before persisting
        raw_rec = {
            "schema_version": 2,
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rig_id": "spoofed-id",
            "host": "private-lan-hostname",
            "lan_ip": "192.0.2.20",
            "node_rpc_endpoint": "127.0.0.1:18332",
            "payout_address": SAMPLE_XSL_ADDR,
            "workers": [{"worker_id": "w1", "exec_args": "--secret-flag"}],
            "watch_only": {
                "ok": True,
                "addresses": [SAMPLE_XSL_ADDR],
                "masked_address": SAMPLE_XSL_ADDR,
                "mature_xsl": 1.0,
            },
            "derived": {"total_hashrate_hps": 4000.0, "mining_active": True},
        }
        body = json.dumps(raw_rec).encode("utf-8")
        ts_now = int(time.time())
        nonce = "0123456789abcdef0123456789abcdef"
        sig = sign_ingest_payload("rig-alpha", ts_now, nonce, body, rig_token)
        st, _, _ = _http_req(
            f"{base}/api/v1/ingest",
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Scruple-Rig": "rig-alpha",
                "X-Scruple-Timestamp": str(ts_now),
                "X-Scruple-Nonce": nonce,
                "X-Scruple-Signature": sig,
            },
            body=body,
        )
        assert st == 200

        # Login with NIP-98 and verify GET /state & GET /config
        _, _, chal_raw = _http_req(f"{base}/api/v1/auth/challenge", method="POST", body=b"")
        chal = json.loads(chal_raw)["challenge"]
        login_body = json.dumps({"challenge": chal}).encode("utf-8")
        ev = _make_signed_event(TEST_PRIV, expected_url, "POST", login_body, chal)
        b64 = base64.b64encode(json.dumps(ev).encode()).decode()
        st, hdrs, _ = _http_req(
            f"{base}/api/v1/auth/login",
            method="POST",
            headers={"Authorization": f"Nostr {b64}"},
            body=login_body,
        )
        assert st == 200
        cookie = hdrs["set-cookie"].split(";", 1)[0]

        st, _, state_raw = _http_req(f"{base}/api/v1/state", headers={"Cookie": cookie})
        assert st == 200
        st_json = json.loads(state_raw)
        assert st_json["rig_id"] == "rig-alpha"
        assert st_json["host"] == "rig-alpha"
        assert "lan_ip" not in st_json
        assert "node_rpc_endpoint" not in st_json
        assert st_json["payout_address"] != SAMPLE_XSL_ADDR
        assert "exec_args" not in json.dumps(st_json)
        assert st_json["watch_only"]["addresses"][0] != SAMPLE_XSL_ADDR

        st, _, cfg_raw = _http_req(f"{base}/api/v1/config", headers={"Cookie": cookie})
        assert st == 200
        cfg_txt = cfg_raw.decode("utf-8")
        assert rig_token not in cfg_txt
        assert SAMPLE_XSL_ADDR not in cfg_txt
    finally:
        srv.shutdown()
        srv.server_close()


def test_legacy_v1_synthesis_honest_posture_and_daily_usage(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    t0 = dt.datetime(2026, 12, 14, 10, 0, 0, tzinfo=dt.timezone.utc)
    t1 = dt.datetime(2026, 12, 14, 10, 10, 0, tzinfo=dt.timezone.utc)  # 600s later
    for idx, ts_dt in enumerate((t0, t1)):
        append_jsonl(
            log_dir,
            {
                "schema_version": 1,
                "collected_at": ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "host": "rig-1",
                "power": {"watts": 120.0},
                "miners": {
                    "mode": "xsl-solo",
                    "solo": {"active": True, "hashrate_hps": 4200.0 + idx * 100, "blocks_found": 1},
                    "pool": {"active": False},
                },
                "derived": {"total_hashrate_hps": 4200.0 + idx * 100, "mining_active": True, "blocks_found_total": 1},
            },
        )

    now_ts = t1.timestamp() + 30
    rec = rig_latest(log_dir, "rig-1", now=now_ts)
    assert rec is not None
    # Legacy v1 synthesized worker and honest None posture
    assert len(rec["workers"]) == 1
    assert rec["workers"][0]["worker_id"] == "rig-1/solo"
    assert rec["workers"][0]["active"] is True
    assert rec["node_posture"] == {"outbound_only": None, "rpc_loopback": None}

    # 600s active @ 120W = 1/6 h = 0.17h, 120W * (1/6 h) / 1000 = 0.02 kWh
    assert rec["daily_usage"]["hours_mined_today"] == pytest.approx(0.17, abs=0.01)
    assert rec["daily_usage"]["kwh_today"] == pytest.approx(0.02, abs=0.001)

    fl = fleet_snapshot(log_dir, now=now_ts)
    assert fl["active_workers"] == 1
    assert fl["daily_usage"]["hours_mined_today"] == pytest.approx(0.17, abs=0.01)
    assert fl["daily_usage"]["kwh_today"] == pytest.approx(0.02, abs=0.001)
    assert "cost" not in json.dumps(fl).lower()
    # Direct scrubber test preserves numeric usage fields
    scrubbed = scrub_record_for_vps(rec, mask_addresses=True)
    assert scrubbed["host"] == "rig-1"


def test_pool_miner_api_merge_and_fleet_dedup(tmp_path: Path) -> None:
    url = pool_miner_api_url("https://scruple.eu/api/v1/stats", SAMPLE_XSL_ADDR)
    assert url == f"https://scruple.eu/api/v1/miner/{SAMPLE_XSL_ADDR}"
    assert pool_miner_api_url("ftp://bad.example/stats", SAMPLE_XSL_ADDR) is None

    pm_raw = {
        "found": True,
        "account": {
            "address": "xsl1secretinternalpooladdr",
            "pending_grains": 687803,
            "paid_grains": 1141077,
            "accepted_shares": 3560,
            "rejected_shares": 2,
            "blocks_found": 0,
            "best_difficulty": 1092482910,
            "last_seen": 1797266608,
        },
        "active_workers": [
            {
                "worker_id": "w-349",
                "worker_name": "win-worker-1",
                "agent": "scruple/0.0.7",
                "reported_hps": 810.0,
                "share_difficulty": 45391,
                "best_difficulty": 1164895,
                "connected_secs": 2471,
            }
        ],
        "worker_totals": [
            {"worker_name": "win-worker-1", "accepted_shares": 2408, "rejected_shares": 1, "online": True}
        ],
        "estimated_pplns_share_pct": 0.12534,
        "estimated_next_block_grains": 124087,
    }
    pm = cherry_pick_pool_miner(pm_raw, pool_name="scruple.eu")
    assert pm["ok"] is True
    assert pm["active_worker_count"] == 1
    assert pm["total_hashrate_hps"] == 810.0
    assert pm["pending_xsl"] == pytest.approx(0.00687803, abs=1e-8)
    assert "address" not in pm
    assert "xsl1secretinternalpooladdr" not in json.dumps(pm)

    fdir = tmp_path / "fixture"
    fdir.mkdir()
    (fdir / "host_output.txt").write_text(
        """===HOSTNAME===
rig-1
===TIME_LOCAL===
14
===UNITS===
scruple-miner|active|enabled|threads=16;pool_scheme=;payout=;no_listen=0;uptime_secs=3600
===RAPL===
rapl|100000000|1000000000|130000000|1250000000
===SOLO_JOURNAL===
1797260000.0 [miner] height=2955 hashrate=4340.0 H/s total_hashes=90000000 blocks_found=1
===POOL_JOURNAL===
===END===
""",
        encoding="utf-8",
    )
    (fdir / "node_snapshot.json").write_text(json.dumps({"ok": True, "height": 2955}), encoding="utf-8")
    (fdir / "pool_stats.json").write_text(json.dumps({"pool_name": "scruple.eu", "height": 2955}), encoding="utf-8")
    (fdir / "pool_miner.json").write_text(json.dumps(pm_raw), encoding="utf-8")

    # Disabled pool_miner_api_enabled -> ignores pool_miner.json
    rec_off = collect_once(
        CollectorTarget(rig_id="rig-1", external_apis=True, pool_miner_api_enabled=False),
        fixture_dir=fdir,
    )
    assert rec_off["pool_miner"]["ok"] is False
    assert [w["worker_id"] for w in rec_off["workers"]] == ["rig-1/solo"]

    # Enabled -> merges win-worker-1, preserves local hashes_per_watt
    log_dir = tmp_path / "logs"
    for rid in ("rig-1", "rig-2"):
        rec = collect_once(
            CollectorTarget(rig_id=rid, external_apis=True, pool_miner_api_enabled=True, log_dir=log_dir),
            fixture_dir=fdir,
        )
        assert rec["pool_miner"]["ok"] is True
        assert rec["derived"]["total_hashrate_hps"] == 4340.0
        # 4340 / 120W = 36.17 H/W (must NOT include remote 810 H/s)
        assert rec["derived"]["hashes_per_watt"] == pytest.approx(36.17, abs=0.05)
        assert [w["worker_id"] for w in rec["workers"]] == [f"{rid}/solo", "win-worker-1"]
        assert rec["workers"][1]["rig_id"] == "pool/scruple.eu"
        assert rec["workers"][1]["source"] == "pool_api"
        append_jsonl(log_dir, rec)

    now_ts = dt.datetime.strptime(rec["collected_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    ).timestamp() + 10
    fl = fleet_snapshot(log_dir, stale_after_secs=300, now=now_ts)
    # 2 solo workers + 1 deduplicated pool_api worker = 3 active workers
    assert fl["active_workers"] == 3
    assert len(fl["workers"]) == 3
    # 4340*2 + 810 added once = 9490.0
    assert fl["total_hashrate_hps"] == pytest.approx(9490.0, abs=0.1)
    assert fl["pool_miner"]["ok"] is True
    assert fl["pool_miner"]["active_worker_count"] == 1
