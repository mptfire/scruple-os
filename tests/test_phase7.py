"""Phase 7 tests: fetch_json retry, offline worker persistence, api-stale fallback, and hours_today."""

from __future__ import annotations

import datetime as dt
import io
import json
import urllib.error
from pathlib import Path
from unittest import mock

import pytest

from scruple_os.collector import append_jsonl, fetch_json
from scruple_os.storage import fleet_snapshot


class _FakeResp:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_fetch_json_retries_once_on_transient_error() -> None:
    calls = {"n": 0}

    def _flaky_urlopen(req: object, timeout: int = 10) -> _FakeResp:
        calls["n"] += 1
        if calls["n"] == 1:
            raise urllib.error.URLError("transient reset")
        return _FakeResp(200, b'{"ok": true, "height": 2965}')

    with (
        mock.patch("scruple_os.collector.urllib.request.urlopen", side_effect=_flaky_urlopen),
        mock.patch("scruple_os.collector.time.sleep", return_value=None),
    ):
        res = fetch_json("https://scruple.eu/api/v1/stats", timeout=5)
    assert calls["n"] == 2
    assert res == {"ok": True, "height": 2965}


def _sample_with_pool(ts_dt: dt.datetime, pool_ok: bool, workers: list[dict], pending_xsl: float = 0.01) -> dict:
    return {
        "schema_version": 2,
        "rig_id": "rig-1",
        "collected_at": ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": "rig-1",
        "window": {"start_hour": 8, "end_hour": 22, "in_window": True, "state": "active"},
        "miners": {
            "mode": "xsl-solo",
            "solo": {"active": True, "enabled": True, "hashrate_hps": 4300.0, "blocks_found": 1, "threads": 16},
            "pool": {"active": False, "enabled": False},
        },
        "workers": workers,
        "pool_miner": (
            {
                "ok": True,
                "pool_name": "scruple.eu",
                "pending_xsl": pending_xsl,
                "paid_xsl": 0.0114,
                "active_worker_count": sum(1 for w in workers if w.get("source") == "pool_api"),
                "offline_workers": [],
            }
            if pool_ok
            else {"ok": False}
        ),
        "derived": {"total_hashrate_hps": 4300.0, "mining_active": True, "blocks_found_total": 1},
    }


def test_worker_api_stale_and_offline_persistence_and_hours_today(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    t0 = dt.datetime(2026, 12, 14, 10, 0, 0, tzinfo=dt.timezone.utc)
    t1 = dt.datetime(2026, 12, 14, 10, 10, 0, tzinfo=dt.timezone.utc)  # +600s

    both_workers = [
        {
            "worker_id": "rig-1/solo",
            "mode": "solo",
            "active": True,
            "enabled": True,
            "hashrate_hps": 4300.0,
            "threads": 16,
            "blocks_found": 1,
            "template_source": "own-node",
            "transport": "local-rpc",
            "uptime_secs": 3600,
            "schedule": "08:00–22:00",
        },
        {
            "worker_id": "win-worker-1",
            "rig_id": "pool/scruple.eu",
            "mode": "pool",
            "active": True,
            "enabled": True,
            "hashrate_hps": 815.0,
            "accepted": 100,
            "rejected": 0,
            "template_source": "pool-assigned",
            "transport": "pool-api",
            "uptime_secs": 1800,
            "schedule": "24/7",
            "source": "pool_api",
        },
    ]
    append_jsonl(log_dir, _sample_with_pool(t0, pool_ok=True, workers=both_workers, pending_xsl=0.012))
    append_jsonl(log_dir, _sample_with_pool(t1, pool_ok=True, workers=both_workers, pending_xsl=0.012))

    # Case 1: t2 -> transient pool_miner API failure (pool_ok=False) -> desktop stays as api-stale, pending cached
    t2 = dt.datetime(2026, 12, 14, 10, 12, 0, tzinfo=dt.timezone.utc)
    append_jsonl(log_dir, _sample_with_pool(t2, pool_ok=False, workers=[both_workers[0]]))
    fl_stale = fleet_snapshot(log_dir, stale_after_secs=300, now=t2.timestamp() + 10)
    assert fl_stale["active_workers"] == 1
    assert len(fl_stale["workers"]) == 2
    by_id = {w["worker_id"]: w for w in fl_stale["workers"]}
    assert by_id["rig-1/solo"]["status"] == "active"
    assert by_id["rig-1/solo"]["hours_today"] == pytest.approx(0.2, abs=0.01)  # 720s = 0.2h
    assert by_id["win-worker-1"]["status"] == "api-stale"
    assert by_id["win-worker-1"]["active"] is False
    assert by_id["win-worker-1"]["last_seen_secs"] == pytest.approx(130.0, abs=0.5)
    assert by_id["win-worker-1"]["hours_today"] == pytest.approx(0.17, abs=0.01)  # 600s = 0.17h
    assert len(fl_stale["offline_workers"]) == 1
    assert fl_stale["offline_workers"][0]["status"] == "api-stale"
    assert fl_stale["pool_miner"]["ok"] is True
    assert fl_stale["pool_miner"]["stale"] is True
    assert fl_stale["pool_miner"]["pending_xsl"] == 0.012

    # Case 2: t3 -> pool API responds ok=True with desktop missing -> real disconnect ("offline")
    t3 = dt.datetime(2026, 12, 14, 10, 15, 0, tzinfo=dt.timezone.utc)
    append_jsonl(log_dir, _sample_with_pool(t3, pool_ok=True, workers=[both_workers[0]]))
    fl_off = fleet_snapshot(log_dir, stale_after_secs=300, now=t3.timestamp() + 10)
    by_id_off = {w["worker_id"]: w for w in fl_off["workers"]}
    assert by_id_off["win-worker-1"]["status"] == "offline"
    assert by_id_off["win-worker-1"]["last_seen_secs"] == pytest.approx(310.0, abs=0.5)
    assert fl_off["offline_workers"][0]["status"] == "offline"
