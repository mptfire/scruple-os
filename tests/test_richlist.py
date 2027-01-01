from __future__ import annotations

import hashlib
import json
import threading
import urllib.request
from pathlib import Path

from scruple_os.crypto import bech32_encode, _convertbits, is_valid_scruple_address, parse_scruple_address
from scruple_os.richlist import RichListCache, TopIndex, validate_richlist
from scruple_os.rpc import build_watch_only_snapshot
from scruple_os.storage import scrub_record_for_vps
from scruple_os.config import load_config
from scruple_os.server import create_server

ADDR_HASH = hashlib.sha256(b"scrupleos-test-holder-1").hexdigest()
_ADDR_CONV = _convertbits(list(bytes.fromhex(ADDR_HASH)), 8, 5, True)
ADDR_BECH = bech32_encode("xsl", [1] + _ADDR_CONV, "bech32m")
ADDR_LEGACY = f"xsl1:{ADDR_HASH}"


def _top_rows(n: int = 1000) -> list[dict]:
    rows = []
    for i in range(1, n + 1):
        # use real bech32 for first row, others distinct legacy-formatted hashes (parse_scruple_address accepts xsl1:<64hex>)
        if i == 1:
            addr = ADDR_BECH
            bal = 43032589392
        else:
            h = f"{i:064x}"
            addr = f"xsl1:{h}"
            bal = max(1, 43032589392 - i * 1000000)
        rows.append({"rank": i, "address": addr, "balance": bal, "multisig": False, "ins": i, "outs": 0})
    # ensure strictly descending after replacing #1
    for i in range(1, len(rows)):
        if rows[i]["balance"] >= rows[i - 1]["balance"]:
            rows[i]["balance"] = rows[i - 1]["balance"] - 1
    return rows


def _sample_rich(top_n: int = 1000) -> dict:
    return {
        "network": "mainnet", "height": 7750, "tip_hash": "ab" * 32, "digest": "de" * 32,
        "supply": 775000000000, "addresses": 3001, "top": _top_rows(top_n),
        "distribution": [{"min": 0, "max": 100000, "addresses": 10, "coins": 500}],
        "trends": {"points": []}, "mining": {"spans": []},
    }


def test_position_rank_and_formats() -> None:
    # synthetic fixture sanity: valid bech32m encoding of the deterministic test hash
    assert is_valid_scruple_address(ADDR_BECH) is True
    assert parse_scruple_address(ADDR_BECH)[2] == ADDR_HASH
    snap = _sample_rich(1000)
    idx = TopIndex(snap)
    # match via legacy hash format against bech32 row in top
    p = idx.position(ADDR_LEGACY)
    assert p["rank_known"] is True and p["rank"] == 1
    assert p["balance_grains"] == 43032589392
    # top #100 balance = threshold
    p100 = idx.position(snap["top"][99]["address"])
    assert p100["rank"] == 100 and p100["to_top10_grains"] is not None

    # wallet below top1000 with live node balance -> honest bound >1000 and exact gap
    cutoff = idx.top1000_threshold
    h_small = "ff" * 32
    live = {"balance_grains": cutoff // 2, "utxos": 2}
    ps = idx.position(f"xsl1:{h_small}", live)
    assert ps["rank_known"] is False and ps["rank_bound"] == ">1000" and ps["rank"] is None
    assert ps["balance_grains"] == cutoff // 2 and ps["balance_source"] == "node_live"
    assert ps["to_top1000_grains"] == (cutoff - cutoff // 2 + 1)

    # zero balance -> unfunded, no fake rank bound
    pz = idx.position(f"xsl1:{'ee'*32}", {"balance_grains": 0, "utxos": 0})
    assert pz["unfunded"] is True and pz["rank_bound"] is None and pz["rank"] is None


def test_watch_only_per_address_and_scrub() -> None:
    def hb(hexs: str):
        return [int(hexs[i:i + 2], 16) for i in range(0, 64, 2)]

    h1 = "11" * 32
    h2 = "22" * 32
    utxos = [
        {"outpoint": {"height": 100, "out_index": 0}, "mature": True, "utxo": {"is_coinbase": False, "output": {"addr_hash": hb(h1), "amount": 100000000}}},
        {"outpoint": {"height": 101, "out_index": 0}, "mature": True, "utxo": {"is_coinbase": False, "output": {"addr_hash": hb(h2), "amount": 50000000}}},
    ]
    wo = build_watch_only_snapshot(
        addresses=[f"xsl1:{h1}"], extra_addresses=[f"xsl1:{h2}"], utxos_raw=utxos, hist_raw=None, chain_height=120, mask=False
    )
    # wallet totals only watch address (1.0 XSL), not extra
    assert wo["mature_xsl"] == 1.0 and wo["utxo_count"] == 1
    assert len(wo["per_address"]) == 2
    by_h = {x["hash"]: x for x in wo["per_address"]}
    assert by_h[h1]["balance_grains"] == 100000000 and by_h[h2]["balance_grains"] == 50000000

    # masked -> no per_address and scrub strips it
    wo_m = build_watch_only_snapshot(
        addresses=[f"xsl1:{h1}"], extra_addresses=[f"xsl1:{h2}"], utxos_raw=utxos, hist_raw=None, chain_height=120, mask=True
    )
    assert "per_address" not in wo_m
    rec = {"watch_only": wo, "payout_address": f"xsl1:{h1}"}
    scrubbed = scrub_record_for_vps(rec, mask_addresses=True)
    assert "per_address" not in scrubbed["watch_only"]


def test_richlist_cache_and_position_http(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    clock = [1000.0]
    calls = {"n": 0}
    def fetch():
        calls["n"] += 1
        return _sample_rich()
    rc = RichListCache(log_dir, fetcher=fetch, now_fn=lambda: clock[0])
    assert rc.get()["has_snapshot"] and calls["n"] == 1
    clock[0] += 5
    rc.get()
    assert calls["n"] == 1

    # position_response with watch + extra addresses
    pr = rc.position_response(
        watch_addresses=[ADDR_LEGACY], watch_labels=["Pool wallet"],
        extra_addresses=[ADDR_BECH], extra_labels=["Duplicate of #1"],
        latest_rec={"watch_only": {"masked": False, "per_address": []}},
        query_addrs=[ADDR_LEGACY, "not-an-address"],
    )
    assert pr["ok"] and pr["watch_positions"][0]["label"] == "Pool wallet"
    assert len(pr["watch_positions"]) == 1  # deduped by hash
    assert len(pr["lookup"]) == 1 and len(pr["invalid_lookups"]) == 1

    # HTTP endpoints
    cfg = load_config(env={}, overrides={"port": 0, "log_dir": log_dir, "mode": "local", "auth_mode": "none", "deploy_target": "local", "watch_only_addresses": [ADDR_LEGACY], "richlist_extra_addresses": [ADDR_LEGACY]})
    srv = create_server(cfg)
    srv.rich_list = rc
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/richlist", timeout=5) as resp:
            assert resp.status == 200 and json.loads(resp.read())["has_snapshot"] is True
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/richlist/position?addr={ADDR_LEGACY}", timeout=5) as resp:
            d = json.loads(resp.read())
            assert d["ok"] and d["lookup"][0]["rank"] == 1 and len(d["watch_positions"]) == 1
    finally:
        srv.shutdown()
        srv.server_close()
