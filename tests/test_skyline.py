from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from scruple_os.skyline import SkylineCache
from scruple_os.config import load_config
from scruple_os.server import create_server

NOW = int(time.time())


def _rec(t: int, solo: float, pool_w: dict[str, float], base: float | None = None) -> dict:
    ws = [{"worker_id": k, "source": "pool_api", "rig_id": "pool/scruple.eu", "hashrate_hps": v} for k, v in pool_w.items()]
    return {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)),
        "rig_id": "rig-main",
        "derived": {"total_hashrate_hps": solo if base is None else base},
        "miners": {"solo": {"active": solo > 0, "hashrate_hps": solo}},
        "workers": ws,
        "pool_miner": {"ok": True, "pending_xsl": 0.02, "paid_xsl": 0.4},
    }


def _write(log_dir: Path, rows: list[dict]) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    day = time.strftime("%Y%m%d", time.gmtime(NOW))
    (log_dir / f"unitrig-{day}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def test_skyline_candles_and_gaps_and_inspect(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    # records every 60s for 30 min (30 points), leave a 4h gap before them so an empty bucket exists
    rows = []
    for i in range(30):
        t = NOW - 30 * 60 + i * 60
        # open rises from 1000 to 2000
        s = 1000 + i * 35
        rows.append(_rec(t, s, {"wA": 500, "wB": 300 if i < 15 else 0}))
    # earlier records 3 hours ago (prior window for oldest candle comparisons)
    rows.insert(0, _rec(NOW - 2 * 3600, 800, {"wA": 500}))
    # attach solo coinbase inside latest window to latest tail record so _tail_last_record sees it
    cb = {"hash": "aa", "height": 7403, "out_index": 0, "amount_grains": 100_000_000, "timestamp": NOW - 15 * 60}
    rows[-1]["solo_coinbases"] = [cb]
    _write(log_dir, rows)

    sk = SkylineCache(log_dir, now_fn=lambda: NOW)
    out = sk.get(1.0 * 0 + 6.0, buckets=30)  # hours=6 -> our 30-min records occupy last few buckets, early buckets empty
    assert out["ok"] is True
    empty_n = sum(1 for b in out["buckets"] if b["empty"])
    assert empty_n > 0
    non_e = [b for b in out["buckets"] if not b["empty"]]
    assert all(b["close"] == round(b["close"], 1) for b in non_e)
    assert out["pulse"]["pool_unpaid_xsl"] == 0.02
    # solo + pool avg consistency inside non-empty buckets: solo_avg + pool_avg ~ avg_hps
    for b in non_e:
        assert abs((b["solo_avg_hps"] + b["pool_avg_hps"]) - b["avg_hps"]) < 5.0

    # coinbase mapped to one bucket -> solo_blocks_total >= 1
    assert out["pulse"]["solo_blocks_total"] >= 1

    # inspect last non-empty bucket
    target = non_e[-1]
    insp = sk.inspect(target["t0"], target["t1"])
    assert insp["ok"] and insp["contributors"]
    solo_c = next(c for c in insp["contributors"] if c["id"] == "solo")
    assert solo_c["kind"] == "solo" and abs(solo_c["share_pct"] - 100 * solo_c["avg_hps"] / max(1, insp["total_avg_hps"])) < 1.0

    # invalid range raises
    try:
        sk.inspect(200, 100)
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_skyline_http_route(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    rows = [_rec(NOW - 600 + i * 60, 1000 + i * 10, {"wA": 400}) for i in range(10)]
    _write(log_dir, rows)
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir, "mode": "local", "auth_mode": "none", "deploy_target": "local"})
    srv = create_server(cfg)
    srv.skyline = SkylineCache(log_dir)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/skyline?hours=24", timeout=5) as r:
            assert r.status == 200 and json.loads(r.read())["ok"]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/skyline?t0={NOW-200}&t1={NOW}", timeout=5) as r:
            d = json.loads(r.read())
            assert d["ok"] and isinstance(d["contributors"], list)
        for bad in ("hours=99", "t0=100&t1=50"):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/skyline?{bad}", timeout=5)
                raise AssertionError("expected 400")
            except urllib.error.HTTPError as e:
                assert e.code == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_skyline_inspect_cross_day_coinbase_ledger(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    prev_day = time.strftime("%Y%m%d", time.gmtime(NOW - 86400))
    today = time.strftime("%Y%m%d", time.gmtime(NOW))
    cb_ts = NOW - 20 * 3600  # yesterday/earlier block time
    # yesterday file tail has no coinbases (predates ledger); today tail carries persistent ledger
    r_y1 = _rec(NOW - 86400 + 100, 1000, {}); r_y1["solo_coinbases"] = []
    r_y2 = _rec(NOW - 86400 + 200, 1000, {}); r_y2["solo_coinbases"] = []
    (log_dir / f"unitrig-{prev_day}.jsonl").write_text(json.dumps(r_y1) + "\n" + json.dumps(r_y2) + "\n")
    cb = {"hash": "ab", "height": 7403, "out_index": 0, "amount_grains": 100_000_000, "timestamp": cb_ts}
    r_t1 = _rec(NOW - 100, 1200, {}); r_t1["solo_coinbases"] = [cb]
    r_t2 = _rec(NOW, 1300, {}); r_t2["solo_coinbases"] = [cb]
    (log_dir / f"unitrig-{today}.jsonl").write_text(json.dumps(r_t1) + "\n" + json.dumps(r_t2) + "\n")
    sk = SkylineCache(log_dir, now_fn=lambda: NOW)
    insp = sk.inspect(cb_ts - 500, cb_ts + 500)
    assert insp["ok"] and len(insp["solo_blocks"]) == 1 and insp["solo_blocks"][0]["height"] == 7403


def test_skyline_network_scope_and_ingest_merge(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    sk = SkylineCache(log_dir, now_fn=lambda: NOW)
    # push 150 synthetic headers every ~300s with work ~2e9
    hrows = []
    base_t = NOW - 150 * 300
    for i in range(150):
        ts = base_t + i * 300 + (50 if i % 5 == 0 else 0)
        w = 2_000_000_000 + (i % 7) * 10_000_000
        hrows.append([i + 1, ts, w])
    res = sk.ingest_headers({"schema": "net_headers_v1", "headers": hrows[:100]})
    assert res["ok"] and res["count"] == 100
    # merge second half (idempotent overlap)
    sk.ingest_headers({"schema": "net_headers_v1", "headers": hrows[80:]})
    H = sk._get_headers()
    assert len(H) == 150

    net = sk.get(24.0, buckets=30, scope="network")
    assert net["ok"] and net["network"] is True
    assert net["pulse"]["avg_hps"] > 0 and net["pulse"]["avg_interval_s"] is not None
    ne = [b for b in net["buckets"] if not b["empty"]]
    assert len(ne) >= 5
    assert all(b.get("blocks_n", 0) >= 0 for b in ne)

    # all-chain hours=0 covers all headers rolling span
    net_all = sk.get(0.0, buckets=40, scope="network")
    assert net_all["ok"] and net_all["t_end"] - net_all["t_start"] > 0

    insp = sk.inspect(net["t_start"] + 1000, net["t_start"] + 5000, scope="network")
    assert insp["ok"] and insp["network"] and "avg_interval_s" in insp and isinstance(insp["fastest"], list)

    # bad header payload rejected
    try:
        sk.ingest_headers({"schema": "wrong"})
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_skyline_worker_and_solo_scopes(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    rows = []
    for i in range(30):
        t = NOW - 1800 + i * 60
        rows.append(_rec(t, 1000 + i * 20, {"wA": 500, "wB": 200 + i * 3}))
    _write(log_dir, rows)
    sk = SkylineCache(log_dir, now_fn=lambda: NOW + 10)
    w = sk.get(24.0, buckets=10, scope="worker", worker="wA")
    assert w["ok"] and w["scope"] == "worker"
    wn = [b for b in w["buckets"] if not b["empty"]]
    assert wn and all(abs(b["avg_hps"] - 500) < 5.0 for b in wn)
    so = sk.get(24.0, buckets=10, scope="solo")
    sn = [b for b in so["buckets"] if not b["empty"]]
    assert so["ok"] and so["scope"] == "solo"
    assert abs(sn[-1]["close"] - (1000 + 29 * 20)) < 1
