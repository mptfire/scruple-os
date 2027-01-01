from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from scruple_os.chainboard import (
    RETRY_BACKOFF_SECS,
    ChainBoardCache,
    validate_snapshot,
)
from scruple_os.config import load_config
from scruple_os.server import create_server


def _sample_snap(height: int = 7751, tip: str = "ab" * 32) -> dict:
    return {
        "v": 1,
        "network": "mainnet",
        "generated_at": 1000.0,
        "chain": {"height": height, "header_height": height, "tip_hash": tip},
        "params": {"target_spacing": 300, "block_reward": 100000000},
        "mempool": {"count": 1, "bytes": 341},
        "node": {"connected_peers": 8},
        "blocks": [[height, 1798727000, 2000000000, 1, 127, 0]],
        "series": [[height, 1798727000, 2000000000]],
        "fees_24h": {},
    }


def test_chainboard_cache_ttl_backoff_and_disk(tmp_path: Path) -> None:
    clock = [1000.0]
    calls = {"n": 0, "fail": False}
    log_dir = tmp_path / "logs"
    log_dir.mkdir()

    def fetcher():
        calls["n"] += 1
        if calls["fail"]:
            raise RuntimeError("upstream timeout")
        return _sample_snap(7751 + calls["n"])

    c = ChainBoardCache(log_dir, fetcher=fetcher, now_fn=lambda: clock[0])
    r1 = c.get()
    assert r1["has_snapshot"] and r1["snapshot"]["chain"]["height"] == 7752
    assert calls["n"] == 1
    assert (tmp_path / "chain-board.json").is_file()

    # within TTL: no new fetch
    clock[0] += 5.0
    r2 = c.get()
    assert calls["n"] == 1 and r2["snapshot"]["chain"]["height"] == 7752

    # past TTL with upstream failure: serves stale cache, error hidden when cache present, backoff respected
    calls["fail"] = True
    clock[0] += 30.0
    r3 = c.get()
    assert calls["n"] == 2 and r3["stale_cache"] is True and r3["has_snapshot"]
    clock[0] += 1.0
    c.get()
    assert calls["n"] == 2  # still inside retry backoff

    # after backoff recovers
    calls["fail"] = False
    clock[0] += RETRY_BACKOFF_SECS + 2
    r4 = c.get()
    assert r4["stale_cache"] is False and r4["snapshot"]["chain"]["height"] == 7754

    # fresh instance loads from disk even when upstream down
    calls["fail"] = True
    c2 = ChainBoardCache(log_dir, fetcher=fetcher, now_fn=lambda: clock[0] + 100)
    r5 = c2.get()
    assert r5["has_snapshot"] and r5["snapshot"]["chain"]["height"] == 7754


def test_chainboard_crosscheck_and_validation(tmp_path: Path) -> None:
    tip = "cd" * 32
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    c = ChainBoardCache(log_dir, fetcher=lambda: _sample_snap(100, tip), now_fn=lambda: 50.0)
    rig = {"node": {"ok": True, "height": 100, "tip_hash": tip, "mempool": 1}, "collected_at": "x"}
    out = c.get(rig_node=rig)
    cc = out["node_crosscheck"]
    assert cc["same_height"] is True and cc["tip_hash_match"] is True and cc["mempool_match"] is True

    for bad in (None, [], {}, {"chain": {"height": -1}}, {"chain": {"height": 1, "tip_hash": "x"}, "params": {}, "blocks": []}):
        try:
            validate_snapshot(bad)
            raise AssertionError(f"accepted invalid snapshot: {bad}")
        except ValueError:
            pass


def test_chainboard_http_route_and_auth(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir, "mode": "local", "auth_mode": "none", "deploy_target": "local"})
    srv = create_server(cfg)
    srv.chain_board = ChainBoardCache(log_dir, fetcher=lambda: _sample_snap(1234), now_fn=lambda: 1000.0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/chain-board", timeout=5) as resp:
            assert resp.status == 200
            d = json.loads(resp.read())
        assert d["ok"] is True and d["has_snapshot"] is True
        assert d["snapshot"]["chain"]["height"] == 1234
    finally:
        srv.shutdown()
        srv.server_close()
