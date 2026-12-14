"""Tests for Phase 8: alerts removal, combined fleet history + temps, Braille chart/logs API."""

from __future__ import annotations

import base64
import datetime as dt
import json
import threading
import urllib.request
from pathlib import Path

from scruple_os.collector import _scrub_log_lines, append_jsonl
from scruple_os.config import load_config
from scruple_os.server import create_server
from scruple_os.storage import load_history, scrub_record_for_vps
from tests.test_server import _make_signed_event, _xonly_pubkey_hex

TEST_PRIV = 0x0000000000000000000000000000000000000000000000000000000000000003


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


def test_alerts_removed_and_config_clean(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    assert not (root / "scruple_os" / "alerts.py").exists()

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(
        env={},
        overrides={"mode": "local", "bind": "127.0.0.1", "port": 0, "log_dir": log_dir},
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        st, _, raw = _http_req(f"http://127.0.0.1:{port}/api/v1/config")
        assert st == 200
        body = json.loads(raw)
        assert "alerts" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_combined_fleet_history_and_temp_summary(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    t0 = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=20)
    t1 = t0 + dt.timedelta(minutes=10)
    recs = [
        {
            "schema_version": 2,
            "rig_id": "rig-1",
            "collector_transport": "ssh",
            "collected_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host_health": {"temp_c": 65.0},
            "derived": {"total_hashrate_hps": 4000.0},
            "workers": [
                {"worker_id": "rig-1/solo", "source": "systemd", "hashrate_hps": 4000.0},
                {"worker_id": "desktop-1", "source": "pool_api", "hashrate_hps": 800.0},
            ],
        },
        {
            "schema_version": 2,
            "rig_id": "rig-1",
            "collector_transport": "ssh",
            "collected_at": t1.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host_health": {"temp_c": 70.0},
            "derived": {"total_hashrate_hps": 4200.0},
            "pool_miner": {"ok": True, "total_hashrate_hps": 900.0},
            "miners": {"pool": {"active": False}},
        },
    ]
    for rec in recs:
        append_jsonl(log_dir, rec)

    fleet_hist = load_history(log_dir, hours=1)
    assert len(fleet_hist["points"]) == 2
    assert fleet_hist["points"][0]["hps"] == 4800.0
    assert fleet_hist["points"][1]["hps"] == 5100.0
    assert fleet_hist["summary"]["avg_hps"] == 4950.0
    assert fleet_hist["summary"]["avg_temp"] == 67.5
    assert fleet_hist["summary"]["peak_temp"] == 70.0
    assert fleet_hist["summary"]["min_temp"] == 65.0

    # Single-rig query excludes external pool workers from rig hashrate
    rig_hist = load_history(log_dir, hours=1, rig_id="rig-1")
    assert rig_hist["points"][0]["hps"] == 4000.0
    assert rig_hist["points"][1]["hps"] == 4200.0


def test_log_scrubbing_and_logs_endpoint(tmp_path: Path) -> None:
    long_tail = "x" * 260
    nsec_fake = "nsec1" + "q" * 58
    sec = {
        "SOLO_JOURNAL": (
            f"1765733000.00 rig scruple-miner[12]: cookie=/home/alice/scruple/.cookie "
            f"Bearer supersecret123 {nsec_fake} {long_tail}\n"
        ),
        "POOL_JOURNAL": "1765733005.00 rig pool[9]: Auth Basic abc123== from /opt/miner/cfg\n",
        "NODE_JOURNAL": "1765733010.00 rig scruple-node[5]: height=2970 peers=5\n",
    }
    lines = _scrub_log_lines(sec, limit=40)
    assert len(lines) == 3
    joined = "\n".join(lines)
    assert "/home/alice" not in joined
    assert "/opt/miner" not in joined
    assert "supersecret123" not in joined
    assert "abc123==" not in joined
    assert ".cookie" not in joined
    assert nsec_fake not in joined
    assert "[path]" in joined
    assert "Bearer [redacted]" in joined
    assert "Basic [redacted]" in joined
    assert "[nsec-redacted]" in joined
    assert "[solo]" in lines[0]
    assert "[pool]" in lines[1]
    assert "[node]" in lines[2]

    rec = {
        "schema_version": 2,
        "rig_id": "rig-1",
        "collected_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "recent_logs": lines,
    }
    scrubbed = scrub_record_for_vps(rec, strip_network=True)
    assert "recent_logs" not in scrubbed

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    append_jsonl(log_dir, rec)

    # Local mode serves scrubbed recent_logs
    local_cfg = load_config(
        env={},
        overrides={"mode": "local", "bind": "127.0.0.1", "port": 0, "log_dir": log_dir},
    )
    srv = create_server(local_cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        st, _, raw = _http_req(f"http://127.0.0.1:{port}/api/v1/logs")
        assert st == 200
        body = json.loads(raw)
        assert body["ok"] is True
        assert body["disabled"] is False
        assert len(body["lines"]) == 3

        st_bad, _, _ = _http_req(f"http://127.0.0.1:{port}/api/v1/logs?rig=bad/id")
        assert st_bad == 400
    finally:
        srv.shutdown()
        srv.server_close()

    # VPS mode disables logs endpoint
    allowed_pub = _xonly_pubkey_hex(TEST_PRIV)
    expected_url = "https://vps.example/api/v1/auth/login"
    vps_cfg = load_config(
        env={},
        overrides={
            "mode": "server",
            "deploy_target": "vps",
            "bind": "127.0.0.1",
            "port": 0,
            "behind_tls": True,
            "allowed_npubs": [allowed_pub],
            "expected_url": expected_url,
            "log_dir": log_dir,
        },
    )
    vsrv = create_server(vps_cfg)
    vport = vsrv.server_address[1]
    vt = threading.Thread(target=vsrv.serve_forever, daemon=True)
    vt.start()
    try:
        base = f"http://127.0.0.1:{vport}"
        st_u, _, _ = _http_req(f"{base}/api/v1/logs")
        assert st_u == 401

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

        st_l, _, vraw = _http_req(f"{base}/api/v1/logs", headers={"Cookie": cookie})
        assert st_l == 200
        vbody = json.loads(vraw)
        assert vbody == {"ok": True, "disabled": True, "lines": []}
    finally:
        vsrv.shutdown()
        vsrv.server_close()
