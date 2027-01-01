"""Offline demo mode: synthetic dataset + loopback-only dashboard (`scruple-os demo`).

No network calls, no real addresses, no real rig names. All synthetic addresses are valid
Bech32m Scruple addresses (version 1) derived from deterministic SHA-256 seeds.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import random
import shutil
import signal
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import load_config
from .crypto import _convertbits, bech32_encode
from .server import create_server

DEMO_GRAINS = 100_000_000


def synthetic_address(seed: str) -> str:
    """Deterministic valid Bech32m Scruple address (version 1) from a seed string."""
    h = hashlib.sha256(("scrupleos-demo-v1:" + seed).encode("utf-8")).hexdigest()
    conv = _convertbits(list(bytes.fromhex(h)), 8, 5, True) or []
    return bech32_encode("xsl", [1] + conv, "bech32m")


def _synthetic_hash(seed: str) -> str:
    return hashlib.sha256(("scrupleos-demo-v1:" + seed).encode("utf-8")).hexdigest()


def build_richlist_snapshot(now_ts: int, tip_h: int, supply_gr: int, seed: int = 2027) -> dict[str, Any]:
    rng = random.Random(seed)
    top: list[dict[str, Any]] = []
    n = 250
    for i in range(n):
        frac = i / (n - 1)
        bal = int(165 * (0.16 / 165) ** frac * (1 + rng.uniform(-0.06, 0.06)) * DEMO_GRAINS)
        t_last = now_ts - int((rng.random() ** 0.85) * 52 * 86400) - 3600
        t_first = t_last - rng.randint(5, 140) * 86400
        h_first = max(1, tip_h - (now_ts - t_first) // 305)
        h_last = max(h_first, tip_h - (now_ts - t_last) // 305)
        top.append({
            "rank": i + 1,
            "address": synthetic_address(f"holder-{i}"),
            "legacy": "",
            "balance": bal,
            "utxos": max(1, int(bal / (15 * DEMO_GRAINS)) + rng.randint(0, 3)),
            "ins": rng.randint(2, 85),
            "outs": (0 if i % 5 == 0 else rng.randint(1, 42)),
            "first_in": {"height": h_first, "time": t_first},
            "last_in": {"height": h_last, "time": t_last},
            "first_out": {"height": max(1, h_last - 3), "time": t_last - 2 * 86400} if i % 5 != 0 else None,
            "last_out": {"height": max(1, h_last - 1), "time": t_last - 3600} if i % 5 != 0 else None,
            "multisig": (i % 37 == 0),
        })

    def _place(addr: str, slot: int, bal: int, utxos: int, ins: int, outs: int) -> None:
        item = dict(top[min(slot, len(top) - 1)])
        item.update({
            "address": addr, "legacy": addr, "balance": int(bal), "utxos": utxos,
            "ins": ins, "outs": outs,
            "first_in": {"height": tip_h - 1900, "time": now_ts - 24 * 86400},
            "last_in": {"height": tip_h - 18, "time": now_ts - 2 * 86400},
            "first_out": {"height": tip_h - 1500, "time": now_ts - 15 * 86400},
            "last_out": {"height": tip_h - 900, "time": now_ts - 6 * 86400},
            "multisig": False,
        })
        top.insert(min(slot, len(top)), item)

    _place(synthetic_address("watch-main"), 12, int(18.4 * DEMO_GRAINS), 4, 6, 2)
    _place(synthetic_address("watch-pool"), 48, int(6.2 * DEMO_GRAINS), 9, 28, 4)
    top = top[:n]
    for i, row in enumerate(top):
        row["rank"] = i + 1

    concentrations = [
        {"top": 10, "coins": int(supply_gr * 0.3814)},
        {"top": 100, "coins": int(supply_gr * 0.8083)},
        {"top": 1000, "coins": int(supply_gr * 0.9859)},
    ]
    distribution = []
    bands = [(0, 100_000), (100_000, 1_000_000), (1_000_000, 10_000_000), (10_000_000, 100_000_000),
             (100_000_000, 250_000_000), (250_000_000, 500_000_000), (500_000_000, 1_000_000_000)]
    for lo, hi in bands:
        rows = [r for r in top if lo <= r["balance"] < hi]
        distribution.append({
            "min": lo, "max": hi, "addresses": max(1, len(rows) * 3), "coins": sum(r["balance"] for r in rows) or max(lo, 1),
        })

    points = []
    npts = 30
    chain_start = now_ts - 45 * 86400
    for i in range(npts):
        t = chain_start + int((now_ts - chain_start) * i / (npts - 1))
        sup = int(supply_gr * (0.35 + 0.65 * i / (npts - 1)))
        points.append({
            "height": max(1, int(tip_h * (0.15 + 0.85 * i / (npts - 1)))),
            "holders": 400 + i * 70,
            "supply": sup,
            "time": t,
            "top10": int(sup * (0.42 - 0.0005 * i)),
            "top100": int(sup * (0.84 - 0.0002 * i)),
            "still": [int(sup * (0.61 - 0.0003 * i)), int(sup * 0.43), int(sup * 0.18), int(sup * 0.07)],
        })

    return {
        "version": 1,
        "network": "mainnet",
        "generated_at": now_ts,
        "height": tip_h,
        "tip_hash": _synthetic_hash("tip"),
        "tip_time": now_ts - 120,
        "digest": _synthetic_hash("digest"),
        "grains_per_xsl": DEMO_GRAINS,
        "supply": supply_gr,
        "addresses": 3026,
        "addresses_ever": 9000,
        "utxos": 26747,
        "genesis_unspendable": 0,
        "hashrate": {"hps": 7_550_000.0, "blocks": 500, "seconds": 151000.0},
        "distribution": distribution,
        "concentration": concentrations,
        "top": top,
        "trends": {"every_blocks": 100, "still_days": 7, "chain_start": chain_start, "points": points},
        "mining": {
            "pool_min_payees": 120,
            "settle_blocks": 24,
            "named": [],
            "spans": [
                {"days": d, "blocks": int(288 * d), "pools": int(192 * d), "individuals": int(68 * d), "pending": int(28 * d)}
                for d in (7, 30, 182, 365)
            ],
        },
        "utxo_check": {"node": 26747, "indexer": 26747, "genesis_outputs": 1, "match": True},
    }


def build_chain_snapshot(now_ts: int, tip_h: int, seed: int = 2027) -> dict[str, Any]:
    rng = random.Random(seed + 7)
    blocks = []
    t = now_ts - 30
    for i in range(30):
        interval = rng.randint(180, 460)
        h = tip_h - i
        blocks.append({
            "height": h, "hash": _synthetic_hash(f"block-{h}"), "timestamp": t - i * 310,
            "interval_secs": interval, "txs": rng.randint(1, 4), "size_bytes": rng.randint(200, 1200),
            "work": 10 ** 14 * (i + 1),
        })
    series = [[tip_h - 199 + i, now_ts - (200 - i) * 305, int(2.0e14 + i * 1.5e11 + rng.randint(-20000000000000, 20000000000000))] for i in range(200)]
    return {
        "version": 1,
        "generated_at": now_ts,
        "network": "mainnet",
        "chain": {
            "height": tip_h, "header_height": tip_h, "tip_hash": _synthetic_hash("tip"),
            "tip_time": now_ts - 120, "genesis_time": now_ts - 45 * 86400,
            "size_bytes": 5_660_000, "total_txs": 14267, "total_fees": 5_498_249,
            "total_work": 10 ** 17, "next_target_bits": "0x1d01d257",
            "largest_block": {"height": 1899, "size_bytes": 1_000_000, "txs": 120},
            "utxo_count": 26747,
        },
        "params": {
            "target_spacing": 300, "coinbase_maturity": 24, "dust_floor": 5000,
            "lwma_window": 60, "genesis_work": 10 ** 12,
        },
        "blocks": blocks,
        "mempool": {"count": 3, "bytes": 4200, "fees": 33},
        "node": {
            "connected_peers": 7, "known_peers": 95, "peers_at_tip": 7, "best_peer_height": tip_h,
            "banned": 0, "dsproofs": 0, "clock_skew_warnings": 0, "median_rtt_ms": 91,
            "inbound": 0, "outbound": 7,
        },
        "fees_24h": {"avg_tx_bytes": 884, "median_fee": 853, "rate_median": 1},
        "series": series,
        "mining": {"network_hashrate_hps": 7_930_000.0, "blocks_24h": 279, "avg_block_interval": 308},
    }


def build_demo_snapshot(now_ts: int, days: int = 7, seed: int = 2027, tip_h: int = 7828) -> dict[str, Any]:
    """Build the synthetic rich list + chain snapshots used to seed server RAM caches."""
    supply_gr = tip_h * DEMO_GRAINS
    return {
        "richlist": build_richlist_snapshot(now_ts, tip_h, supply_gr, seed),
        "chain": build_chain_snapshot(now_ts, tip_h, seed),
    }


def build_demo_dataset(log_dir: Path, seed: int = 2027, days: int = 7, now_ts: int | None = None) -> dict[str, Any]:
    """Generate synthetic JSONL telemetry logs with a single buffered write per day-file."""
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    now_ts = int(time.time()) - 30 if now_ts is None else int(now_ts)
    days = max(1, int(days))
    span_secs = days * 86400
    step = 120
    n_rec = int(span_secs // step) + 1
    start_ts = now_ts - span_secs
    rng = random.Random(seed)

    watch_main = synthetic_address("watch-main")
    watch_pool = synthetic_address("watch-pool")
    watch_save = synthetic_address("watch-save")
    watch_main_hash = _synthetic_hash("watch-main")
    watch_pool_hash = _synthetic_hash("watch-pool")
    watch_save_hash = _synthetic_hash("watch-save")
    tip_h = 7828

    # solo coinbases: one ~1.65h ago, others spread back over the window
    cb_offsets = [1.65 * 3600, 5.4 * 3600, 14.2 * 3600, 47.0 * 3600, 96.0 * 3600]
    cb_offsets = [o for o in cb_offsets if o <= span_secs - 60] or [60.0]
    cb_heights = [tip_h - int(o // 305) - 1 for o in cb_offsets]
    coinbases_all = [
        {
            "hash": _synthetic_hash(f"solo-cb-{i}"), "height": cb_heights[i], "out_index": 0,
            "amount_grains": DEMO_GRAINS, "timestamp": int(now_ts - cb_offsets[i]),
        }
        for i in range(len(cb_offsets))
    ]
    coinbases_all.sort(key=lambda c: c["timestamp"])

    # pool ledger integration
    cum_pool = 0.0
    paid_gr = 0
    files: dict[Path, list[str]] = {}
    recs_written = 0
    for i in range(n_rec):
        t = start_ts + i * step
        frac = i / max(1, n_rec - 1)
        solo_hps = round(3650 + 420 * math.sin(frac * 19.0) + 180 * math.sin(frac * 53.0) + rng.uniform(-90, 90), 1)
        p1 = round(760 + 85 * math.sin(frac * 27.0) + rng.uniform(-30, 30), 1)
        p2 = round(690 + 70 * math.cos(frac * 23.0) + rng.uniform(-25, 25), 1)
        pool_hps = round(p1 + p2, 1)
        diff_hashes = 2_357_747_557.0
        reward_gr = DEMO_GRAINS
        cum_pool += (pool_hps * step / diff_hashes) * reward_gr * 0.985
        pend = cum_pool - paid_gr
        while pend >= 0.031 * DEMO_GRAINS:
            paid_gr += int(0.031 * DEMO_GRAINS)
            pend = cum_pool - paid_gr
        cbs_so_far = [c for c in coinbases_all if c["timestamp"] <= t]
        height_t = int(tip_h - (now_ts - t) / 310.0)
        iso = datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        workers = [
            {
                "worker_id": "rig-alpha/solo", "mode": "solo", "active": True, "enabled": True,
                "hashrate_hps": solo_hps, "threads": 8, "accepted": None, "rejected": None,
                "blocks_found": len(cbs_so_far), "total_hashes": int(solo_hps * (t - start_ts + 1000)),
                "pending_grains": None, "pending_xsl": None, "template_source": "local-node",
                "transport": "local", "uptime_secs": 64000, "sample_age_secs": 20, "schedule": "continuous",
            },
            {
                "worker_id": "worker-1", "rig_id": "pool/scruple-pool", "source": "pool_api", "mode": "pool",
                "active": True, "enabled": True, "hashrate_hps": p1, "threads": None,
                "accepted": int(12000 + i * 2.2), "rejected": 3, "blocks_found": 0, "total_hashes": None,
                "pending_grains": int(pend * 0.53), "pending_xsl": round(pend * 0.53 / DEMO_GRAINS, 8),
                "template_source": "pool", "transport": "stratum", "uptime_secs": 42000, "sample_age_secs": 25,
                "last_share_at": t - 4, "agent": "xmrig/6.22", "share_difficulty": 10000, "best_difficulty": 4100000,
                "schedule": "continuous",
            },
            {
                "worker_id": "worker-2", "rig_id": "pool/scruple-pool", "source": "pool_api", "mode": "pool",
                "active": True, "enabled": True, "hashrate_hps": p2, "threads": None,
                "accepted": int(9800 + i * 2.0), "rejected": 2, "blocks_found": 0, "total_hashes": None,
                "pending_grains": int(pend * 0.47), "pending_xsl": round(pend * 0.47 / DEMO_GRAINS, 8),
                "template_source": "pool", "transport": "stratum", "uptime_secs": 41500, "sample_age_secs": 22,
                "last_share_at": t - 6, "agent": "xmrig/6.22", "share_difficulty": 10000, "best_difficulty": 2900000,
                "schedule": "continuous",
            },
        ]
        rec = {
            "schema_version": 2, "rig_id": "rig-alpha", "collector_transport": "local",
            "collected_at": iso, "fresh": True, "reachable": True,
            "lan_ip": "10.0.0.10", "node_rpc_endpoint": "http://127.0.0.1:18332",
            "host": {"hostname": "rig-alpha", "platform": "linux"},
            "host_health": {"hostname": "rig-alpha", "cpu_model": "Demo CPU", "cpu_threads": 8, "load_1m": 2.4, "mem_total_bytes": 16 * 1024**3, "mem_used_bytes": 5 * 1024**3},
            "power": {"rated_tdp_watts": 145.0, "current_watts": 145.0, "kwh_today": round(0.5 * (i + 1) / n_rec, 3)},
            "miners": {
                "mode": "hybrid",
                "solo": {"active": True, "enabled": True, "hashrate_hps": solo_hps, "threads": 8, "height": height_t, "total_hashes": int(solo_hps * (t - start_ts + 1000)), "blocks_found": len(cbs_so_far), "uptime_secs": 64000 + i * step, "sample_age_secs": 12},
                "pool": {"active": True, "enabled": True, "hashrate_hps": pool_hps, "threads": 4, "conn": True, "accepted": int(12000 + i * 4.2), "rejected": 5, "blocks": 0, "pending_grains": int(pend), "pending_xsl": round(pend / DEMO_GRAINS, 8), "uptime_secs": 42000 + i * step, "sample_age_secs": 25},
            },
            "workers": workers,
            "derived": {"total_hashrate_hps": round(solo_hps + pool_hps, 1), "mining_active": True, "blocks_found_total": len(cbs_so_far), "net_share_pct": round((solo_hps + pool_hps) / 7_550_000.0 * 100.0, 6), "expected_xsl_day_window": 0.0712, "expected_xsl_day_24h": 0.0712, "solo_expected_hours_per_block": 194.0, "hashes_per_watt": 23.3},
            "node": {"ok": True, "height": height_t, "header_height": height_t, "network_difficulty_hashes": diff_hashes, "network_hashrate_hps": 7_550_000.0, "avg_block_time_secs": 308.0, "last_block_timestamp": t - 140, "mempool": 3, "mempool_bytes": 4200, "utxo_count": 26747, "pruned_below_height": max(1, height_t - 2000), "peer_count": 7, "ban_count": 0, "coinbase_maturity": 24, "block_reward_grains": reward_gr, "txindex": False, "clock_skew_warnings": 0, "dsproof_count": 0, "randomx_epoch": 3, "randomx_blocks_until_rotation": 295, "randomx_epoch_progress_pct": 85.6},
            "pool_miner": {"ok": True, "pool_name": "scruple-pool", "total_hashrate_hps": pool_hps, "active_worker_count": 2, "active_workers": 2, "offline_workers": 0, "paid_grains": int(paid_gr), "pending_grains": int(pend), "paid_xsl": round(paid_gr / DEMO_GRAINS, 8), "pending_xsl": round(pend / DEMO_GRAINS, 8), "accepted_shares": int(12000 + i * 4.2), "rejected_shares": 5, "estimated_next_block_grains": 0, "estimated_next_block_xsl": 0.0, "estimated_pplns_share_pct": 0.02, "last_seen": t - 10, "best_difficulty": 4100000},
            "pool_api": {"ok": True, "pool_name": "scruple-pool", "network": "mainnet", "pool_hashrate_hps": pool_hps, "network_hashrate_hps": 7_550_000.0, "height": height_t, "network_difficulty_hashes": diff_hashes, "block_reward_grains": reward_gr, "last_block_timestamp": t - 140, "target_block_time_secs": 300, "avg_block_time_secs": 308.0, "mempool_txs": 3, "mempool_bytes": 4200, "fee_bps": 100, "active_workers": 3, "blocks_confirmed": 0, "blocks_found": 0},
            "watch_only": {
                "ok": True, "configured": True, "masked": False,
                "addresses": [watch_main], "masked_address": watch_main[:10] + "…",
                "utxo_count": 4, "mature_grains": int(18.4 * DEMO_GRAINS), "mature_xsl": 18.4,
                "immature_grains": 0, "immature_xsl": 0.0, "immature_blocks": [],
                "total_grains": int(18.4 * DEMO_GRAINS), "total_xsl": 18.4, "recent_events": [],
                "per_address": [{"address": watch_main, "hash": watch_main_hash, "balance_grains": int(18.4 * DEMO_GRAINS), "utxos": 4, "version": 1}],
            },
            "payout_address": watch_main,
            "solo_coinbases": cbs_so_far,
            "pool_blocks": [], "recent_logs": [], "parse_warnings": [], "security_warnings": [],
            "uptime_secs": 64000 + i * step,
        }
        rig_key = "rig-alpha"
        day = iso[:10].replace("-", "")
        target = log_dir / f"{rig_key}-{day}.jsonl"
        files.setdefault(target, []).append(json.dumps(rec, separators=(",", ":")))
        recs_written += 1

    for path, lines in files.items():
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "records": recs_written, "days": days, "tip_height": tip_h,
        "watch_main": watch_main, "watch_pool": watch_pool, "watch_save": watch_save,
        "watch_main_hash": watch_main_hash, "watch_pool_hash": watch_pool_hash, "watch_save_hash": watch_save_hash,
        "snapshots": build_demo_snapshot(now_ts, days, seed, tip_h),
    }


def create_demo_server(
    port: int = 8790, data_dir: str | Path | None = None, seed: int = 2027, days: int = 7, now_ts: int | None = None
) -> tuple[Any, Any, Path | None]:
    """Create the loopback-only demo server with RAM-seeded snapshots and stubbed fetchers."""
    created_tmp: Path | None = None
    if data_dir is None:
        created_tmp = Path(tempfile.mkdtemp(prefix="scrupleos-demo-"))
        base_dir = created_tmp
    else:
        base_dir = Path(data_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
    log_dir = base_dir / "logs"
    ds = build_demo_dataset(log_dir, seed=seed, days=days, now_ts=now_ts)
    cfg = load_config(
        env={},
        overrides={
            "bind": "127.0.0.1", "port": int(port), "mode": "local", "deploy_target": "local",
            "auth_mode": "none", "log_dir": log_dir,
            "watch_only_addresses": [ds["watch_main"]],
            "watch_only_labels": ["Mining wallet"],
            "richlist_extra_addresses": [ds["watch_pool"], ds["watch_save"]],
            "richlist_labels": ["Pool rewards", "Savings"],
            "watch_only_mask_addresses": False,
            "private_wallets_enabled": False,
            "ingest_enabled": False,
        },
    )
    srv = create_server(cfg)
    rich = ds["snapshots"]["richlist"]
    chain = ds["snapshots"]["chain"]
    srv.rich_list._mem = copy.deepcopy(rich)
    srv.rich_list._fetched_at = time.time() + 3600
    srv.rich_list._last_attempt = time.time() + 3600
    srv.rich_list._last_error = None
    srv.rich_list.fetcher = lambda: copy.deepcopy(rich)
    srv.chain_board._mem = copy.deepcopy(chain)
    srv.chain_board._fetched_at = time.time() + 3600
    srv.chain_board._last_attempt = time.time() + 3600
    srv.chain_board._last_error = None
    srv.chain_board.fetcher = lambda: copy.deepcopy(chain)
    return srv, cfg, created_tmp


def run_demo(port: int = 8790, data_dir: str | Path | None = None, seed: int = 2027, days: int = 7) -> int:
    """Start the offline demo server on loopback and serve until SIGINT/SIGTERM."""
    srv, _cfg, created_tmp = create_demo_server(port=port, data_dir=data_dir, seed=seed, days=days)

    def _stop(_signum, _frame):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, OSError):
        pass
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    print(f"ScrupleOS demo running at {base}/ (synthetic data only; Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            srv.shutdown()
        except Exception:
            pass
        srv.server_close()
        if created_tmp is not None:
            shutil.rmtree(created_tmp, ignore_errors=True)
    return 0
