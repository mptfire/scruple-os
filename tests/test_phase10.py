"""Tests for Phase 10: electricity kWh backfill and stacked fleet history fields."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from scruple_os.collector import append_jsonl
from scruple_os.storage import _daily_usage_by_rig, load_history


def test_daily_usage_backfills_watts_on_same_utc_day(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    now_dt = dt.datetime.now(dt.timezone.utc).replace(minute=0, second=0, microsecond=0)
    # Put 3 points strictly within the same UTC day:
    t0 = now_dt.replace(hour=1)
    t1 = now_dt.replace(hour=11)  # 10 hours later; power.watts was None earlier in the day
    t2 = now_dt.replace(hour=13)  # 2 hours later; power.watts=145.0 is now configured

    for ts, watts in ((t0, None), (t1, None), (t2, 145.0)):
        append_jsonl(
            log_dir,
            {
                "schema_version": 2,
                "rig_id": "rig-1",
                "collected_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "power": {"watts": watts},
                "derived": {"mining_active": True, "total_hashrate_hps": 4300.0},
            },
        )
    # Also test a rig with zero wattage readings all day -> kwh_today must remain None
    for ts in (t0, t1):
        append_jsonl(
            log_dir,
            {
                "schema_version": 2,
                "rig_id": "nowatts",
                "collected_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "power": {"watts": None},
                "derived": {"mining_active": True, "total_hashrate_hps": 900.0},
            },
        )

    usage = _daily_usage_by_rig(log_dir, now=t2.timestamp(), max_gap_secs=43200.0)
    assert usage["rig-1"]["hours_mined_today"] == 12.0
    # 12h * 145W = 1.74 kWh (backfilled across the earlier 10h gap too)
    assert usage["rig-1"]["kwh_today"] == 1.74
    assert usage["nowatts"]["hours_mined_today"] == 10.0
    assert usage["nowatts"]["kwh_today"] is None


def test_load_history_includes_base_and_pool_split_fields(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    ts = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    append_jsonl(
        log_dir,
        {
            "schema_version": 2,
            "rig_id": "rig-1",
            "collector_transport": "ssh",
            "collected_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host_health": {"temp_c": 68.0},
            "derived": {"total_hashrate_hps": 4330.0},
            "workers": [
                {"worker_id": "rig-1/solo", "source": "systemd", "hashrate_hps": 4330.0},
                {"worker_id": "win-worker-1", "source": "pool_api", "hashrate_hps": 820.0},
            ],
        },
    )
    hist = load_history(log_dir, hours=1)
    assert len(hist["points"]) == 1
    pt = hist["points"][0]
    assert pt["base_hps"] == 4330.0
    assert pt["pool_hps"] == 820.0
    assert pt["hps"] == 5150.0
    assert pt["tctl"] == 68.0
