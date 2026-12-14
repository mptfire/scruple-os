"""Tests for Phase 14: lightweight Windows/macOS local collectors and cross-platform cookie paths."""

from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import urllib.request
from pathlib import Path
from unittest import mock

from scruple_os.collector import (
    CollectorTarget,
    _format_macos_host_output,
    _format_windows_host_output,
    build_record,
    detect_local_node_data_dir,
    push_record,
    run_host_collect,
)
from scruple_os.config import load_config
from scruple_os.server import create_server


def _http_req(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.read()


def test_cross_platform_cookie_detection(tmp_path: Path) -> None:
    # Windows APPDATA detection
    win_appdata = tmp_path / "AppData" / "Roaming"
    cookie_dir = win_appdata / "scruple"
    cookie_dir.mkdir(parents=True)
    (cookie_dir / ".cookie").write_text("user:pass", encoding="utf-8")

    found_win = detect_local_node_data_dir(
        home=tmp_path / "empty_home",
        env={"APPDATA": str(win_appdata)},
    )
    assert found_win == cookie_dir

    # macOS Application Support detection
    mac_home = tmp_path / "mac_home"
    mac_dir = mac_home / "Library" / "Application Support" / "scruple" / "mainnet-data"
    mac_dir.mkdir(parents=True)
    (mac_dir / ".cookie").write_text("user:pass", encoding="utf-8")

    found_mac = detect_local_node_data_dir(home=mac_home, env={})
    assert found_mac == mac_dir


def test_windows_collector_with_lhm_sensors_and_without() -> None:
    now_utc = dt.datetime(2026, 12, 14, 18, 0, 0, tzinfo=dt.timezone.utc)
    raw_lhm = _format_windows_host_output(
        {
            "hostname": "win-rig",
            "lan_ip": "192.168.1.50",
            "cpu_model": "AMD Ryzen 5 5600",
            "cpu_mhz": 3850,
            "cpu_load_pct": 85,
            "logical_cpus": 12,
            "mem_total_kb": 16_777_216,
            "mem_avail_kb": 8_388_608,
            "temp_c": 71.4,
            "temp_sensor": "lhm",
            "power_w": 68.5,
            "power_source": "lhm",
            "scruple_procs": [{"name": "scruple-pool", "uptime_secs": 3600}],
        },
        now_utc=now_utc,
    )
    target = CollectorTarget(
        rig_id="win-rig",
        transport="local",
        expected_hugepages=1280,  # Linux-only expectation must not flag Windows hosts
        expected_governor="performance",
        rated_tdp_watts=95.0,
    )
    rec = build_record(target=target, host_raw=raw_lhm, now_utc=now_utc)
    hh = rec["host_health"]
    assert hh["host_os"] == "windows"
    assert hh["cpu_model"] == "AMD Ryzen 5 5600"
    assert hh["mem_total_mib"] == 16384
    assert hh["mem_used_mib"] == 8192
    assert hh["temp_c"] == 71.4
    assert hh["temp_sensor"] == "lhm"
    assert hh["config_regression"] is False
    assert rec["power"]["watts"] == 68.5
    assert rec["power"]["source"] == "lhm"

    # Without LibreHardwareMonitor: falls back gracefully to rated_tdp_watts & temp_c=None
    raw_no_lhm = _format_windows_host_output(
        {
            "hostname": "win-rig",
            "cpu_model": "Intel Core i5-12400",
            "mem_total_kb": 16_777_216,
            "mem_avail_kb": 10_000_000,
        },
        now_utc=now_utc,
    )
    rec2 = build_record(target=target, host_raw=raw_no_lhm, now_utc=now_utc)
    assert rec2["host_health"]["host_os"] == "windows"
    assert rec2["host_health"]["temp_c"] is None
    assert rec2["host_health"]["config_regression"] is False
    assert rec2["power"]["watts"] == 95.0
    assert rec2["power"]["source"] == "rated_tdp"


def test_macos_collector_format_and_platform_dispatch() -> None:
    now_utc = dt.datetime(2026, 12, 14, 18, 0, 0, tzinfo=dt.timezone.utc)
    raw_mac = _format_macos_host_output(
        {
            "hostname": "mac-studio",
            "cpu_model": "Apple M2 Max",
            "mem_total_kb": 33_554_432,
            "mem_avail_kb": 16_777_216,
            "load_1m": 4.2,
        },
        now_utc=now_utc,
    )
    target = CollectorTarget(
        rig_id="mac-studio",
        transport="local",
        expected_hugepages=1280,
        rated_tdp_watts=45.0,
    )
    rec = build_record(target=target, host_raw=raw_mac, now_utc=now_utc)
    assert rec["host_health"]["host_os"] == "macos"
    assert rec["host_health"]["cpu_model"] == "Apple M2 Max"
    assert rec["host_health"]["loadavg_1m"] == 4.2
    assert rec["host_health"]["config_regression"] is False
    assert rec["power"]["watts"] == 45.0

    # Verify platform dispatch in run_host_collect
    with mock.patch.object(sys, "platform", "win32"), mock.patch(
        "scruple_os.collector._collect_windows_host", return_value=raw_mac
    ) as win_m:
        assert run_host_collect(target) == raw_mac
        assert win_m.called

    with mock.patch.object(sys, "platform", "darwin"), mock.patch(
        "scruple_os.collector._collect_macos_host", return_value=raw_mac
    ) as mac_m:
        assert run_host_collect(target) == raw_mac
        assert mac_m.called


def test_windows_push_ingest_roundtrip(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    rig_token = "b" * 40
    cfg = load_config(
        env={},
        overrides={
            "mode": "local",
            "bind": "127.0.0.1",
            "port": 0,
            "ingest_enabled": True,
            "ingest_rig_tokens": {"win-desktop": rig_token},
            "log_dir": log_dir,
        },
    )
    srv = create_server(cfg)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        raw_win = _format_windows_host_output(
            {
                "hostname": "WIN-DESKTOP",
                "cpu_model": "AMD Ryzen 7 5800X",
                "mem_total_kb": 33_554_432,
                "mem_avail_kb": 20_000_000,
                "temp_c": 69.0,
                "temp_sensor": "lhm",
            }
        )
        win_target = CollectorTarget(rig_id="win-desktop", transport="local", rated_tdp_watts=105.0)
        rec = build_record(target=win_target, host_raw=raw_win)
        res = push_record(
            rec,
            push_url=f"http://127.0.0.1:{port}/api/v1/ingest",
            rig_id="win-desktop",
            token=rig_token,
            allow_insecure_http=True,
        )
        assert res["ok"] is True

        st, raw_fl = _http_req(f"http://127.0.0.1:{port}/api/v1/rig/win-desktop")
        assert st == 200
        got = json.loads(raw_fl)
        assert got["host_health"]["host_os"] == "windows"
        assert got["host_health"]["cpu_model"] == "AMD Ryzen 7 5800X"
        assert got["host_health"]["temp_c"] == 69.0
    finally:
        srv.shutdown()
        srv.server_close()
