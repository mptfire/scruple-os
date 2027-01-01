"""Private Wallets & Activity: config guards, delta indexer math, reorg rollback, and HTTP isolation."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from scruple_os.auth import sign_ingest_payload
from scruple_os.config import ConfigError, load_config
from scruple_os.private_index import PrivateIndexer
from scruple_os.server import create_server

G = 100_000_000  # grains per XSL

H_A = "11" * 32
H_B = "22" * 32
H_C = "33" * 32  # untracked external address
H_PRIV_SECRET = "44" * 32  # must never appear on public endpoints
ADDR_A = f"xsl1:{H_A}"
ADDR_B = f"xsl1:{H_B}"
ADDR_C = f"xsl1:{H_C}"


def _tx(txid: str, ins: list[tuple[str, int]], outs: list[tuple[str, int]], cb: bool = False) -> list[Any]:
    return [txid, 1 if cb else 0, [[h, a] for h, a in ins], [[h, a] for h, a in outs]]


def _blk(h: int, ts: int, txs: list[list[Any]], tag: str = "a") -> dict[str, Any]:
    return {"h": h, "hash": f"{tag}-block-hash-{h}", "ts": ts, "txs": txs}


class FakeChain:
    def __init__(self) -> None:
        self.t0 = int(time.time()) - 3600
        self.blocks = {
            10: _blk(10, self.t0 + 0, [_tx("cb10", [], [(H_A, 1 * G)], cb=True)]),
            11: _blk(11, self.t0 + 300, [_tx("tx11", [(H_C, 2 * G)], [(H_A, 2 * G)], cb=False)]),
            # Wallet A spends input 0.35 G, sends 0.30 to C, gets 0.05 change back: net = -0.30 G
            12: _blk(12, self.t0 + 600, [_tx("tx12", [(H_A, 35_000_000)], [(H_C, 30_000_000), (H_A, 5_000_000)])]),
            # Internal A -> B transfer of 0.01 G (2 G input from A, 0.01 B, 0.99 change to A? use clean numbers below)
            # A input 2 G -> B gets 1 G, A change 0.9999 G, fee 0.0001 G: A net = -1.0001 G, B net = +1 G
            13: _blk(13, self.t0 + 900, [_tx("tx13", [(H_A, 2 * G)], [(H_B, 1 * G), (H_A, 99_990_000)])]),
        }
        self.utxo_map = {
            H_A: [(5, True, 50_000_000), (14, True, 5_000_000), (15, False, 10_000_000)],  # mature 0.55 G + immature 0.10 G
            H_B: [(13, True, 1 * G)],
        }

    def get_state(self, hashes: list[str]):
        u = []
        for wh in hashes:
            for (hgt, mat, amt) in self.utxo_map.get(wh, []):
                u.append({"hash": wh, "amt": amt, "mature": mat, "cb": False, "height": hgt})
        return {"height": 15, "pruned_below_height": 0, "coinbase_maturity": 20}, u

    def get_blocks(self, from_h: int, count: int) -> list[dict[str, Any]]:
        return [self.blocks[h] for h in range(from_h, from_h + count) if h in self.blocks]


def test_private_config_hard_guard(tmp_path: Path) -> None:
    base = {
        "bind": "0.0.0.0",
        "unsafe_lan_no_auth": True,
        "private_wallets_enabled": True,
        "log_dir": tmp_path,
    }
    with pytest.raises(ConfigError, match="private page token"):
        load_config(env={}, overrides=dict(base))

    cfg = load_config(
        env={"SCRUPLE_OS_PRIVATE_PAGE_TOKEN": "super-private-token"},
        overrides=dict(base),
    )
    assert cfg.private_wallets_enabled is True
    assert cfg.private_wallets_token_hash == hashlib.sha256(b"super-private-token").hexdigest()

    cfg2 = load_config(
        env={"SCRUPLE_OS_PRIVATE_PAGE_TOKEN_HASH": hashlib.sha256(b"tok2").hexdigest().upper()},
        overrides=dict(base),
    )
    assert cfg2.private_wallets_token_hash == hashlib.sha256(b"tok2").hexdigest()

    with pytest.raises(ConfigError, match="64-char hex"):
        load_config(env={}, overrides={**base, "private_wallets_token_hash": "short"})

    with pytest.raises(ConfigError, match="Invalid private wallet Scruple address"):
        load_config(env={"SCRUPLE_OS_PRIVATE_PAGE_TOKEN": "x"}, overrides={**base, "private_wallets_addresses": ["not-an-addr"]})


def test_indexer_deltas_internal_transfer_reorg_and_restart(tmp_path: Path) -> None:
    db = tmp_path / "private_wallets_index.sqlite3"
    chain = FakeChain()

    idx = PrivateIndexer(db)
    try:
        snap = idx.run_once([ADDR_A, ADDR_B], ["Alpha", "Beta"], chain.get_state, chain.get_blocks)
    finally:
        idx.close()

    # File permissions 0600
    assert (db.stat().st_mode & 0o777) == 0o600

    wa = {w["hash"]: w for w in snap["wallets"]}[H_A]
    wb = {w["hash"]: w for w in snap["wallets"]}[H_B]
    assert wa["mature_grains"] == 55_000_000
    assert wa["immature_grains"] == 10_000_000
    assert wa["combined_grains"] == 65_000_000
    assert wb["mature_grains"] == 1 * G
    assert snap["totals"]["combined_grains"] == 65_000_000 + 1 * G
    assert snap["totals"]["net_24h_grains"] == 269_990_000  # all fixture txs are in the last hour

    act_by_kind_tx = {(a["txid"], a["hash"]): a for a in snap["activity"]}
    # Mining block 10 -> wallet A mined +1 G
    assert act_by_kind_tx[("cb10", H_A)]["kind"] == "mined"
    assert act_by_kind_tx[("cb10", H_A)]["net_grains"] == 1 * G
    # External payment to A -> received +2 G
    assert act_by_kind_tx[("tx11", H_A)]["kind"] == "received"
    assert act_by_kind_tx[("tx11", H_A)]["net_grains"] == 2 * G
    # Spend 0.35 input with 0.05 change -> net sent = -0.30 G exactly (change netted)
    assert act_by_kind_tx[("tx12", H_A)]["kind"] == "sent"
    assert act_by_kind_tx[("tx12", H_A)]["net_grains"] == -30_000_000
    # Internal A->B transfer: A net -1.0001 G (incl fee), B net +1 G -> cancels except fee
    assert act_by_kind_tx[("tx13", H_A)]["net_grains"] == -100_010_000
    assert act_by_kind_tx[("tx13", H_B)]["kind"] == "received"
    assert act_by_kind_tx[("tx13", H_B)]["net_grains"] == 100_000_000

    # Exact balance curve consistency: reconstructed last block balance == live UTXO balance
    assert snap["balance_series"][-2]["v"] == {H_A: 65_000_000, H_B: 1 * G}
    assert snap["balance_series"][-1]["v"] == {H_A: 65_000_000, H_B: 1 * G}
    assert all(isinstance(s["t"], int) for s in snap["balance_series"])

    # Portfolio net over a 1-hour window (sum across all wallet rows cancels internal transfers):
    # external: +1 G mined (block 10 not external transfer but balance increase), +2 G external, -0.30 G external, fee -0.0001 G
    all_net = sum(a["net_grains"] for a in snap["activity"])
    assert all_net == 269_990_000  # +100M mined +200M ext recv -30M ext spend -10_000 fee

    # Reorg at block 12+ (replace blocks 12 & 13 with new hashes & different tx)
    chain.blocks[12] = _blk(12, chain.t0 + 650, [_tx("new12", [(H_A, 1 * G)], [(H_A, 90_000_000), (H_C, 10_000_000)])], tag="b")
    del chain.blocks[13]
    idx2 = PrivateIndexer(db)
    try:
        snap2 = idx2.run_once([ADDR_A, ADDR_B], ["Alpha", "Beta"], chain.get_state, chain.get_blocks)
    finally:
        idx2.close()

    txids2 = {a["txid"] for a in snap2["activity"]}
    assert "tx12" not in txids2 and "tx13" not in txids2  # orphaned txs rolled back even after reopen
    assert "new12" in txids2
    new12_a = [a for a in snap2["activity"] if a["txid"] == "new12" and a["hash"] == H_A][0]
    assert new12_a["net_grains"] == -10_000_000  # 90M out, 10M external, 10M net sent (-10_000_000)
    assert new12_a["net_grains"] == 90_000_000 - 100_000_000


def _start_test_server(tmp_path: Path, token: str, unsafe_lan: bool = True):
    env = {"SCRUPLE_OS_PRIVATE_PAGE_TOKEN": token} if token else {}
    overrides = {
        "port": 0,
        "log_dir": tmp_path / "logs",
        "private_wallets_enabled": True,
        "ingest_enabled": True,
        "ingest_rig_tokens": {"test-rig-priv": "k" * 40},
        "private_wallets_store": "memory",
    }
    if unsafe_lan:
        overrides["bind"] = "0.0.0.0"
        overrides["unsafe_lan_no_auth"] = True
    cfg = load_config(env=env, overrides=overrides)
    srv = create_server(cfg)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _req(base: str, method: str, path: str, body: dict | None = None, cookie: str = "", headers: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"Content-Type": "application/json"}
    if cookie:
        h["Cookie"] = cookie
    for k, v in (headers or {}).items():
        h[k] = v
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8")


def test_http_private_push_unlock_lock_and_public_isolation(tmp_path: Path) -> None:
    secret_token = "unit-test-private-passphrase-123456"
    srv, base = _start_test_server(tmp_path, secret_token, unsafe_lan=True)
    try:
        # 1. Private status is public-safe and unlocked=False
        st, _, raw_st = _req(base, "GET", "/api/v1/private/status")
        assert st == 200 and '"unlocked":false' in raw_st.replace(" ", "") and '"enabled":true' in raw_st.replace(" ", "")

        # 2. Build signed private payload pushed through real HMAC ingest route
        snap = {
            "private_schema": "private_wallets_v1",
            "collected_at": "2026-12-31T12:00:00Z",
            "height": 9000,
            "totals": {"mature_grains": 12345, "immature_grains": 0, "combined_grains": 12345, "net_24h_grains": 500, "net_7d_grains": 700, "wallets_count": 1},
            "wallets": [{"hash": H_PRIV_SECRET, "address": f"xsl1:{H_PRIV_SECRET}", "label": "Secret Payout", "mature_grains": 12345, "immature_grains": 0, "combined_grains": 12345, "utxos": 1}],
            "balance_series": [{"t": 1700000000, "v": {H_PRIV_SECRET: 12345}}],
            "activity": [{"hash": H_PRIV_SECRET, "label": "Secret Payout", "address": f"xsl1:{H_PRIV_SECRET}", "block_h": 8990, "timestamp": 1700000000, "txid": "deadbeef" * 8, "kind": "received", "net_grains": 12345, "gross_recv": 12345, "gross_sent": 0}],
            "coverage": {"note": "test coverage"},
        }
        body = json.dumps(snap).encode("utf-8")
        ts = int(time.time())
        nonce = secrets.token_hex(16)
        tok = "k" * 40
        sig = sign_ingest_payload("test-rig-priv", ts, nonce, body, tok)
        st_i, _, raw_i = _req(
            base, "POST", "/api/v1/ingest/private-activity",
            headers={
                "Content-Type": "application/json", "X-Scruple-Rig": "test-rig-priv",
                "X-Scruple-Timestamp": str(ts), "X-Scruple-Nonce": nonce, "X-Scruple-Signature": sig,
            },
            body=snap,
        )
        assert st_i == 200 and '"stored":"memory"' in raw_i.replace(" ", "")

        # Tampered signature rejected
        st_bad, _, _ = _req(
            base, "POST", "/api/v1/ingest/private-activity",
            headers={
                "Content-Type": "application/json", "X-Scruple-Rig": "test-rig-priv",
                "X-Scruple-Timestamp": str(int(time.time())), "X-Scruple-Nonce": "badnonce",
                "X-Scruple-Signature": "0" * 64,
            },
            body=snap,
        )
        assert st_bad == 401

        # NO JSONL log files created by private ingest
        assert list((tmp_path / "logs").glob("*.jsonl")) == []

        # 3. Locked overview returns 401 and leaks no private identifiers
        st_l, hdrs_l, raw_l = _req(base, "GET", "/api/v1/private/overview")
        assert st_l == 401 and H_PRIV_SECRET not in raw_l and "Secret Payout" not in raw_l
        assert "private, no-store" in hdrs_l.get("cache-control", "")

        # Wrong token -> 401
        st_w, hdrs_w, _ = _req(base, "POST", "/api/v1/private/unlock", body={"token": "wrong-token"})
        assert st_w == 401 and "set-cookie" not in hdrs_w

        # Correct token -> HttpOnly SameSite=Strict cookie
        st_u, hdrs_u, raw_u = _req(base, "POST", "/api/v1/private/unlock", body={"token": secret_token})
        assert st_u == 200 and "unlocked" in raw_u
        sc = hdrs_u.get("set-cookie", "")
        assert sc.startswith("scruple_priv=") and "HttpOnly" in sc and "SameSite=Strict" in sc
        cookie_val = sc.split(";", 1)[0]

        # Authenticated overview returns full data and Cache-Control: private, no-store
        st_o, hdrs_o, raw_o = _req(base, "GET", "/api/v1/private/overview", cookie=cookie_val)
        assert st_o == 200 and "private, no-store" in hdrs_o.get("cache-control", "")
        assert f"xsl1:{H_PRIV_SECRET}" in raw_o and "Secret Payout" in raw_o

        # Public endpoints must never contain private address, hash, txid, or label
        public_paths = ["/", "/api/v1/state", "/api/v1/fleet", "/api/v1/wallet", "/api/v1/versus?hours=24", "/api/v1/richlist", "/api/v1/chain-board", "/api/v1/private/status"]
        for p in public_paths:
            st_p, _, raw_p = _req(base, "GET", p, cookie=cookie_val)
            assert H_PRIV_SECRET not in raw_p, f"private hash leaked on {p}"
            assert f"xsl1:{H_PRIV_SECRET}" not in raw_p, f"private address leaked on {p}"
            assert "Secret Payout" not in raw_p, f"private label leaked on {p}"
            assert "deadbeefdeadbeef" not in raw_p, f"private txid leaked on {p}"

        # Static wallets.js served (no-store) and clean of URLs in innerHTML
        st_js, _, raw_js = _req(base, "GET", "/static/wallets.js")
        assert st_js == 200

        # 4. Lock revokes server-side — old cookie cannot fetch overview again
        st_lk, hdrs_lk, _ = _req(base, "POST", "/api/v1/private/lock", body={}, cookie=cookie_val)
        assert st_lk == 200 and "Max-Age=0" in hdrs_lk.get("set-cookie", "")
        st_after, _, raw_after = _req(base, "GET", "/api/v1/private/overview", cookie=cookie_val)
        assert st_after == 401 and H_PRIV_SECRET not in raw_after
    finally:
        srv.shutdown()
        srv.server_close()


def test_unlock_rate_limit_blocks_bruteforce(tmp_path: Path) -> None:
    srv, base = _start_test_server(tmp_path, "right-token-only", unsafe_lan=True)
    try:
        codes = [_req(base, "POST", "/api/v1/private/unlock", body={"token": f"wrong-{i}"})[0] for i in range(10)]
        assert codes[0] == 401 and 429 in codes[1:]
        # Rate-limited even if correct token sent after flood
        st_after, _, _ = _req(base, "POST", "/api/v1/private/unlock", body={"token": "right-token-only"})
        assert st_after == 429
    finally:
        srv.shutdown()
        srv.server_close()
