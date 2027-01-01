"""Tests for `scruple-os demo` synthetic dataset and loopback server."""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from pathlib import Path

from scruple_os.crypto import is_valid_scruple_address
from scruple_os.demo import build_demo_dataset, create_demo_server


def test_demo_dataset_fast_and_valid(tmp_path: Path) -> None:
    t0 = time.time()
    ds = build_demo_dataset(tmp_path / "logs", days=7)
    elapsed = time.time() - t0
    assert elapsed < 5.0, f"demo generation too slow: {elapsed:.2f}s"
    assert ds["records"] > 4000
    files = list((tmp_path / "logs").glob("rig-alpha-*.jsonl"))
    assert len(files) >= 7
    for key in ("watch_main", "watch_pool", "watch_save"):
        assert is_valid_scruple_address(ds[key])
    first = json.loads(files[0].read_text().splitlines()[0])
    assert first["rig_id"] == "rig-alpha"
    assert first["workers"][0]["worker_id"] == "rig-alpha/solo"


def test_demo_server_endpoints(tmp_path: Path) -> None:
    srv, cfg, created = create_demo_server(port=0, data_dir=tmp_path, days=7)
    assert created is None
    assert cfg.bind == "127.0.0.1"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        for path in (
            "/api/v1/state",
            "/api/v1/skyline?hours=24&buckets=48&scope=fleet",
            "/api/v1/richlist",
            "/api/v1/chain-board",
            "/api/v1/versus?hours=168",
            "/api/v1/richlist/position",
        ):
            with urllib.request.urlopen(base + path, timeout=10) as r:
                raw = r.read().decode()
            assert r.status == 200 and len(raw) > 50, path
            # every xsl1 address in the response must be one of the synthetic demo addresses
            import re
            from scruple_os.demo import synthetic_address
            allowed = {synthetic_address(f"holder-{i}") for i in range(260)} | {
                synthetic_address("watch-main"), synthetic_address("watch-pool"), synthetic_address("watch-save"),
            }
            for m in re.findall(r"xsl1[a-z0-9]{20,}", raw):
                assert m in allowed, f"non-synthetic address rendered in {path}: {m[:24]}..."
    finally:
        srv.shutdown()
        srv.server_close()
