"""Tests for time-bucketed load_history downsampling (Phase 15)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from scruple_os.storage import load_history


def test_load_history_downsamples_multiday_uniformly(tmp_path: Path) -> None:
    """Multi-day synthetic dataset > max_points: earliest & latest preserved, uniform buckets."""
    start = dt.datetime(2026, 12, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    n = 10 * 24 * 60  # 10 days @ 60s = 14400 samples (> max_points)
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    path = log_dir / "rig1-20261201.jsonl"
    lines = []
    for i in range(n):
        t = start + dt.timedelta(seconds=60 * i)
        rec = {
            "rig_id": "rig1",
            "collected_at": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "derived": {"total_hashrate_hps": 1000.0 + (i % 3)},
            "host_health": {"temp_c": 50},
            "workers": [],
        }
        lines.append(json.dumps(rec))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    end_ts = (start + dt.timedelta(seconds=60 * (n - 1))).timestamp()
    hist = load_history(log_dir, hours=240.0, max_points=5000, now=end_ts)
    points = hist["points"]

    assert 0 < len(points) <= 5000
    window_secs = 240.0 * 3600.0
    bucket_sec = max(60.0, window_secs / 5000)
    earliest = start.timestamp()
    latest = end_ts
    # earliest & latest are both preserved (within one bucket)
    assert abs(points[0]["t"] - earliest) <= bucket_sec
    assert abs(points[-1]["t"] - latest) <= 60.0
    # uniform spacing: every gap within ±half a bucket of bucket_sec
    gaps = [b["t"] - a["t"] for a, b in zip(points, points[1:])]
    assert gaps
    assert all(bucket_sec * 0.5 <= g <= bucket_sec * 1.5 for g in gaps), (min(gaps), max(gaps))
    assert hist["summary"]["count"] == len(points)
