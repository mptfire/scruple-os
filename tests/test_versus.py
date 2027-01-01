from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from scruple_os.versus import compute_versus
from scruple_os.config import load_config
from scruple_os.server import create_server

H_NOW = int(time.time())


def _rec(t: int, solo_hps: float, scr_hps: float, oth_hps: float = 0.0, paid: int = 1000, pend: int = 0) -> dict:
    workers = []
    if scr_hps:
        workers.append({"worker_id": "w1", "source": "pool_api", "rig_id": "pool/scruple.eu", "hashrate_hps": scr_hps})
    if oth_hps:
        workers.append({"worker_id": "wo1", "source": "pool_api", "rig_id": "pool/testpool pool", "hashrate_hps": oth_hps})
    return {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)),
        "rig_id": "rig-a",
        "miners": {"solo": {"active": solo_hps > 0, "hashrate_hps": solo_hps}},
        "workers": workers,
        "pool_miner": {"ok": True, "paid_grains": paid, "pending_grains": pend},
        "pool_api": {"fee_bps": 100},
        "node": {"network_difficulty_hashes": 2_000_000_000, "block_reward_grains": 100_000_000},
    }


def _write_log(log_dir: Path, recs: list[dict]) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    day = time.strftime("%Y%m%d", time.gmtime(H_NOW))
    p = log_dir / f"gaming-TEST-PLACEHOLDER-{day}.jsonl".replace("gaming-TEST-PLACEHOLDER", "unitrig")
    p.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")


def test_versus_integration_ledger_and_coinbases(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    t0 = H_NOW - 6000
    # 40 samples spaced 120s = 4800s span, ending within 24h of now (t0+4680 = H_NOW+680 -> clamp ok)
    ts = [t0 + i * 100 for i in range(40)]  # 100s steps, total 3900s = 65 min, all inside 24h
    start, end = ts[0], ts[-1]
    # insert one extra record 3h earlier outside span
    recs = [_rec(H_NOW - 30 * 3600, 50000, 0, paid=1, pend=1)]
    for i, t in enumerate(ts):
        # ledger starts 1500, ends 3000 (paid rises, pending drops along the way)
        paid = 1000 + i * 50
        pend = 500 if i < 20 else 0
        recs.append(_rec(t, solo_hps=10000, scr_hps=5000, oth_hps=2000, paid=paid, pend=pend))
    # add coinbase entries to first and last records (one outside window, one inside)
    recs[0]["solo_coinbases"] = [
        {"hash": "aa", "height": 100, "out_index": 0, "amount_grains": 100_000_000, "timestamp": H_NOW - 30 * 3600},
        {"hash": "aa", "height": 101, "out_index": 0, "amount_grains": 100_000_000, "timestamp": start + 120},
    ]
    _write_log(log_dir, recs)

    out = compute_versus(log_dir, hours=24.0, now=H_NOW)
    assert out["ok"] is True
    span = out["span_secs"]
    assert span == end - start
    # expected solo work = 10000 * span
    exp_solo_gh = 10000 * span / 1e9
    assert abs(out["solo"]["work_gh"] - exp_solo_gh) < 1e-3
    # expected pool work = 5000 * span
    exp_pool_gh = 5000 * span / 1e9
    assert abs(out["pool"]["work_gh"] - exp_pool_gh) < 1e-3
    assert abs(out["other_pool"]["work_gh"] - 2000 * span / 1e9) < 1e-3
    # solo: 1 coinbase inside window -> 1.0 XSL; pool ledger delta = 1000 - 1500? check endpoints
    assert out["solo"]["blocks_found"] == 1 and out["solo"]["earned_xsl"] == 1.0
    # first sample paid=1000 pend=500 -> 1500; last paid=2950 pend=0 -> 2950 => delta 1450 grains
    assert out["pool"]["earned_grains"] == 1450
    # raw winner solo; eff winner solo too (1 XSL over small GH)
    assert out["verdict"]["raw_winner"] == "solo"
    assert out["verdict"]["eff_winner"] == "solo"


def test_versus_gap_cap_and_pool_win(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    t0 = H_NOW - 7200
    # two clusters 100s apart, separated by a 5h logging gap -> gap must not create work
    ts = [t0, t0 + 100, t0 + 200, H_NOW - 200, H_NOW - 100, H_NOW]
    recs = [_rec(t, solo_hps=5000, scr_hps=8000, paid=10000 + i * 10000, pend=0) for i, t in enumerate(ts)]
    for i, r in enumerate(recs):
        r["solo_coinbases"] = []  # no solo blocks -> solo earned 0, pool wins
    _write_log(log_dir, recs)
    out = compute_versus(log_dir, hours=24.0, now=H_NOW)
    # work only from 100s intervals (4 intervals of 100s + maybe 100s at end = at most 4 intervals of 100s)
    max_expected_solo_gh = 5000 * 5 * 100 / 1e9
    assert out["solo"]["work_gh"] <= max_expected_solo_gh + 1e-6
    assert out["solo"]["earned_xsl"] == 0.0
    assert out["verdict"]["raw_winner"] == "pool"
    assert out["verdict"]["eff_winner"] == "pool"


def test_versus_http_route(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    ts = [H_NOW - 600 + i * 120 for i in range(6)]
    _write_log(log_dir, [_rec(t, 3000, 2000) for t in ts])
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir, "mode": "local", "auth_mode": "none", "deploy_target": "local"})
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/versus?hours=24", timeout=5) as resp:
            assert resp.status == 200
            d = json.loads(resp.read())
        assert d["ok"] and d["solo"]["earned_xsl"] is not None and d["verdict"]["headline"]
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/versus?hours=999", timeout=5)
            raise AssertionError("expected 400")
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        srv.shutdown()
        srv.server_close()
