"""Tests for ScrupleOS multi-rig collector, sensors, security warnings, and fleet storage."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from scruple_os.collector import (
    CollectorTarget,
    append_jsonl,
    build_record,
    cherry_pick_pool_stats,
    collect_once,
    parse_hwmon,
    parse_rapl,
    validate_rig_id,
)
from scruple_os.storage import fleet_snapshot, load_history, rig_latest, wallet_summary

FIXTURE_HOST_RAW = """===HOSTNAME===
rig-1
===TIME_LOCAL===
14
===UNITS===
scruple-miner|active|enabled|/home/u/scruple mine --threads 12 --full-mem --continuous
scruple-pool-miner|active|enabled|/home/u/scruple mine --pool ws://pool.example:8080/ws --threads 4
scruple-solo-night|inactive|disabled|
scruple-node|active|enabled|/home/u/scruple node --no-listen --prune 2000
===MEMINFO===
MemTotal:       65000000 kB
MemAvailable:   55000000 kB
HugePages_Total:    2100
HugePages_Free:      932
===GOVERNORS===
performance
===CPUMHZ===
3850.25
===LOADAVG===
16.10 15.80 14.90 17/900 12345
===HWMON===
temp|k10temp|temp1_input|Tctl|68200
temp|k10temp|temp3_input|Tccd1|67500
fan|nct6798|fan1_input|1420
===RAPL===
rapl|100000000|1000000000|125000000|1250000000
===SOLO_JOURNAL===
1797260000.123 [miner] height=2942 hashrate=4500.5 H/s total_hashes=90000000 blocks_found=1
===POOL_JOURNAL===
1797260000.456 [pool-miner] conn=true h=2942 hashrate=1450.2 H/s accepted=120 rejected=1 blocks=0 pending=2500000 gr
===END===
"""


def test_validate_rig_id_rejects_path_traversal() -> None:
    assert validate_rig_id("rig-01") == "rig-01"
    for bad in ("../etc", "a/b", "..", "", "rig space"):
        with pytest.raises(ValueError):
            validate_rig_id(bad)


def test_cross_cpu_hwmon_and_rapl_parsing() -> None:
    amd = parse_hwmon(
        "temp|k10temp|temp1_input|Tctl|68200\n"
        "temp|k10temp|temp3_input|Tccd1|67000\n"
        "fan|nct6798|fan1_input|1500\n"
    )
    assert amd["temp_sensor"] == "k10temp"
    assert amd["temp_c"] == 68.2
    assert amd["tccd_c"] == 67.0
    assert amd["fan_rpm"] == 1500

    intel = parse_hwmon(
        "temp|coretemp|temp1_input|Package id 0|59000\n"
        "temp|coretemp|temp2_input|Core 0|55000\n"
    )
    assert intel["temp_sensor"] == "coretemp"
    assert intel["temp_c"] == 59.0

    generic = parse_hwmon("temp|acpitz|temp1_input||48500\n")
    assert generic["temp_sensor"] == "acpitz"
    assert generic["temp_c"] == 48.5

    # 25_000_000 uJ over 250_000_000 ns = 25 J / 0.25 s = 100.0 W
    watts = parse_rapl("rapl|100000000|1000000000|125000000|1250000000\n")
    assert watts == 100.0


def test_cherry_pick_pool_stats_strips_large_arrays() -> None:
    bloated = {
        "pool_name": "scruple.eu",
        "height": 2942,
        "pool_hashrate_hps": 652612,
        "coinbase_maturity": 24,
        "randomx_epoch": 1,
        "leaderboard": [{"id": "abc", "hashrate_7d": [1, 2, 3] * 100}],
        "history": [{"timestamp": 1, "hashrate_hps": 2}] * 500,
        "active_worker_list": ["w1", "w2"],
    }
    lean = cherry_pick_pool_stats(bloated)
    assert lean["ok"] is True
    assert lean["pool_name"] == "scruple.eu"
    assert "leaderboard" not in lean
    assert "history" not in lean
    assert "active_worker_list" not in lean


def test_build_record_warnings_and_efficiency() -> None:
    target = CollectorTarget(
        rig_id="rig-1",
        expected_hugepages=2000,
        expected_governor="performance",
        window_start_hour=8,
        window_end_hour=22,
        external_apis=True,
    )
    rec = build_record(
        target=target,
        host_raw=FIXTURE_HOST_RAW,
        node_snap={
            "ok": True,
            "height": 2940,  # 2 behind pool height 2942 -> triggers node_lag
            "network_hashrate_hps": 10_000_000,
            "clock_skew_warnings": 1,
            "dsproof_count": 0,
        },
        pool_raw={
            "pool_name": "scruple.eu",
            "height": 2942,
            "network_hashrate_hps": 10_800_000,
            "target_block_time_secs": 300,
            "block_reward_grains": 100_000_000,
            "randomx_epoch": 1,
        },
        now_utc=dt.datetime(2026, 12, 14, 15, 0, 0, tzinfo=dt.timezone.utc),
    )
    assert rec["schema_version"] == 2
    assert rec["rig_id"] == "rig-1"
    assert rec["derived"]["total_hashrate_hps"] == pytest.approx(5950.7, abs=0.1)
    assert rec["power"]["watts"] == 100.0
    assert rec["derived"]["hashes_per_watt"] == pytest.approx(59.51, abs=0.05)
    assert rec["node_posture"]["outbound_only"] is True
    assert rec["node_posture"]["rpc_loopback"] is True
    assert "plaintext_pool_ws" in rec["security_warnings"]
    assert "node_lag" in rec["security_warnings"]
    assert "clock_skew" in rec["security_warnings"]
    assert rec["host_health"]["config_regression"] is False


def test_offline_fixture_collect_and_fleet_aggregation(tmp_path: Path) -> None:
    fdir = tmp_path / "fixture"
    fdir.mkdir()
    (fdir / "host_output.txt").write_text(FIXTURE_HOST_RAW, encoding="utf-8")
    (fdir / "node_snapshot.json").write_text(
        json.dumps({"ok": True, "height": 2942, "network_hashrate_hps": 10_000_000}),
        encoding="utf-8",
    )
    (fdir / "watch_only.json").write_text(
        json.dumps(
            {
                "ok": True,
                "configured": True,
                "addresses": ["xsl1:abab...abab"],
                "masked_address": "xsl1:abab...abab",
                "utxo_count": 2,
                "mature_xsl": 1.0,
                "immature_xsl": 1.0,
                "total_xsl": 2.0,
                "immature_blocks": [{"height": 2935, "blocks_remaining": 16, "amount_xsl": 1.0}],
                "recent_events": [{"txid_short": "ab...cd", "timestamp": 1797259000, "amount_xsl": 1.0}],
            }
        ),
        encoding="utf-8",
    )
    (fdir / "pool_stats.json").write_text(
        json.dumps({"pool_name": "scruple.eu", "height": 2942, "leaderboard": [1, 2, 3]}),
        encoding="utf-8",
    )

    log_dir = tmp_path / "logs"
    t1 = CollectorTarget(rig_id="rig-1", log_dir=log_dir, external_apis=False)
    rec1 = collect_once(t1, fixture_dir=fdir)
    # external_apis=False must ignore pool_stats.json
    assert rec1["pool_api"]["ok"] is False
    path1 = append_jsonl(log_dir, rec1)
    assert path1.name.startswith("rig-1-")

    t2 = CollectorTarget(rig_id="rig-2", log_dir=log_dir, external_apis=True)
    rec2 = collect_once(t2, fixture_dir=fdir)
    assert rec2["pool_api"]["ok"] is True
    assert "leaderboard" not in rec2["pool_api"]
    append_jsonl(log_dir, rec2)

    now_ts = dt.datetime.strptime(rec1["collected_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    ).timestamp() + 10

    fleet = fleet_snapshot(log_dir, stale_after_secs=300, now=now_ts)
    assert fleet["total_rigs"] == 2
    assert fleet["active_rigs"] == 2
    assert fleet["total_hashrate_hps"] == pytest.approx(5950.7 * 2, abs=0.2)
    assert len(fleet["workers"]) == 4

    # Watch-only wallet deduplicates shared payout address across both rigs
    wo = wallet_summary(log_dir, now=now_ts)
    assert wo["mature_xsl"] == 1.0
    assert wo["immature_xsl"] == 1.0

    r_gem = rig_latest(log_dir, "rig-2", now=now_ts)
    assert r_gem is not None and r_gem["rig_id"] == "rig-2"

    hist = load_history(log_dir, hours=6, rig_id="rig-1", now=now_ts)
    assert hist["summary"]["count"] == 1
    assert hist["summary"]["avg_hps"] == pytest.approx(5950.7, abs=0.1)
