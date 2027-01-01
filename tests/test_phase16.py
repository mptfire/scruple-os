"""Tests for duplicate worker collapse in fleet_snapshot (Phase 16)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from scruple_os.storage import fleet_snapshot


def _ts(offset: float = 0.0) -> dt.datetime:
    return dt.datetime(2026, 12, 31, 12, 0, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=offset)


def _rec(offset: float, workers=None, pool_miner=None) -> dict:
    r = {
        "rig_id": "rig-1",
        "collected_at": _ts(offset).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workers": workers or [],
        "derived": {"total_hashrate_hps": 1000.0, "mining_active": True},
        "host_health": {"temp_c": 50.0},
    }
    if pool_miner is not None:
        r["pool_miner"] = pool_miner
    return r


def _append(log_dir: Path, rec: dict) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    day = rec["collected_at"][:10].replace("-", "")
    p = log_dir / f"rig-1-{day}.jsonl"
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")


def _active_pool_worker(name: str = "worker-b", rig: str = "pool/testpool") -> dict:
    return {
        "worker_id": name, "rig_id": rig, "mode": "pool", "active": True, "enabled": True,
        "hashrate_hps": 743.0, "source": "pool_api", "transport": "pool-api",
    }


def _offline_row(name: str = "worker-b") -> dict:
    return {
        "worker_id": name, "rig_id": "pool/scruple.eu", "mode": "pool", "active": False,
        "enabled": True, "hashrate_hps": 0.0, "source": "pool_api", "transport": "pool-api",
        "status": "offline",
    }


def test_same_record_active_and_offline_collapses_to_active(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    _append(log_dir, _rec(0, workers=[_active_pool_worker(), _offline_row()]))
    snap = fleet_snapshot(log_dir, stale_after_secs=300, now=_ts(10).timestamp())
    ws_b = [w for w in snap["workers"] if w.get("worker_id") == "worker-b"]
    assert len(ws_b) == 1
    assert ws_b[0]["active"] is True and ws_b[0]["hashrate_hps"] == 743.0


def test_pool_move_does_not_leave_offline_ghost(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    _append(log_dir, _rec(-60, workers=[_active_pool_worker(rig="pool/scruple.eu")]))
    _append(log_dir, _rec(0, workers=[_active_pool_worker(rig="pool/testpool")]))
    snap = fleet_snapshot(log_dir, stale_after_secs=300, now=_ts(10).timestamp())
    ws_b = [w for w in snap["workers"] if w.get("worker_id") == "worker-b"]
    assert len(ws_b) == 1
    assert ws_b[0]["active"] is True and ws_b[0]["rig_id"] == "pool/testpool"


def test_pool_miner_offline_ghost_dropped_when_active_elsewhere(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    pm = {
        "ok": True, "pool_name": "scruple.eu", "pending_grains": 0, "pending_xsl": 0.0,
        "offline_workers": [{"worker_name": "worker-b", "last_seen_secs": 120, "accepted": 10}],
    }
    _append(log_dir, _rec(0, workers=[_active_pool_worker()], pool_miner=pm))
    snap = fleet_snapshot(log_dir, stale_after_secs=300, now=_ts(10).timestamp())
    ws_b = [w for w in snap["workers"] if w.get("worker_id") == "worker-b"]
    assert len(ws_b) == 1 and ws_b[0]["active"] is True


def test_genuinely_offline_worker_still_renders_offline(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    pm = {
        "ok": True, "pool_name": "scruple.eu", "pending_grains": 0, "pending_xsl": 0.0,
        "offline_workers": [{"worker_name": "ghost", "last_seen_secs": 30, "accepted": 5}],
    }
    _append(log_dir, _rec(0, workers=[], pool_miner=pm))
    snap = fleet_snapshot(log_dir, stale_after_secs=300, now=_ts(10).timestamp())
    g = [w for w in snap["workers"] if w.get("worker_id") == "ghost"]
    assert len(g) == 1
    assert g[0]["active"] is False and g[0]["status"] == "offline"
