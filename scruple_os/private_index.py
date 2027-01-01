"""Private wallet activity & balance indexer (runs on collector, never in telemetry JSONL).

Tracks configured private wallet addresses via node get_block deltas (inputs/outputs
addr_hash + amount) into a local SQLite DB, cross-checks balances against live `utxos`
every cycle, rolls back on shallow reorgs, and reconstructs exact per-wallet balance
history from net deltas. Produces a compact snapshot for the private authenticated feed.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .crypto import parse_scruple_address


def _hash_hex(ah: Any) -> str | None:
    if isinstance(ah, (list, tuple)) and len(ah) == 32:
        try:
            return bytes(int(b) & 0xFF for b in ah).hex()
        except (TypeError, ValueError):
            return None
    if isinstance(ah, str) and len(ah) == 64:
        try:
            int(ah, 16)
            return ah.lower()
        except ValueError:
            return None
    return None


def compact_utxos(raw_utxos: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in (raw_utxos or []):
        if not isinstance(item, dict):
            continue
        u = item.get("utxo") or {}
        op = item.get("outpoint") or {}
        out_o = u.get("output") or {}
        hh = _hash_hex(out_o.get("addr_hash"))
        if hh is None:
            continue
        try:
            amt = int(out_o.get("amount") or 0)
            hgt = int(op.get("height") or 0)
        except (TypeError, ValueError):
            continue
        out.append({
            "hash": hh, "amt": amt, "mature": bool(item.get("mature", True)),
            "cb": bool(u.get("is_coinbase")), "height": hgt,
        })
    return out


def _slim_tx(tx: dict[str, Any]) -> list[Any]:
    ins = []
    for i in (tx.get("inputs") or []):
        if isinstance(i, dict):
            ah = i.get("addr_hash")
            try:
                amt = int(i.get("amount") or 0)
            except (TypeError, ValueError):
                continue
            if isinstance(ah, str) and len(ah) == 64:
                ins.append([ah.lower(), amt])
    outs = []
    for o in (tx.get("outputs") or []):
        if isinstance(o, dict):
            ah = o.get("addr_hash")
            try:
                amt = int(o.get("amount") or 0)
            except (TypeError, ValueError):
                continue
            if isinstance(ah, str) and len(ah) == 64:
                outs.append([ah.lower(), amt])
    return [str(tx.get("txid") or ""), 1 if tx.get("is_coinbase") else 0, ins, outs]


def slim_block_local(b: dict[str, Any]) -> dict[str, Any]:
    txs = [_slim_tx(t) for t in (b.get("txs") or []) if isinstance(t, dict)]
    return {
        "h": int(b.get("height") or 0),
        "hash": str(b.get("hash") or ""),
        "ts": int(b.get("timestamp") or 0),
        "txs": txs,
    }


_REMOTE_PRIV_SCRIPT = r"""
import base64, json, os, urllib.request
CFG = json.loads(__CFG_JSON_STR__)
ALLOW = {"info", "utxos", "get_block"}

def read_cookie():
    p = CFG.get("cookie_file") or (os.path.join(CFG["data_dir"], ".cookie") if CFG.get("data_dir") else "")
    if not p:
        return None
    p = os.path.expanduser(p)
    if not os.path.isfile(p):
        return None
    with open(p, "r", encoding="utf-8") as fh:
        return fh.read().strip() or None

def call(method, params=None):
    if method not in ALLOW:
        raise RuntimeError("disallowed RPC method")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    cookie = read_cookie()
    if cookie:
        tok = base64.b64encode((":" + cookie).encode("utf-8")).decode("ascii")
        headers["Authorization"] = "Basic " + tok
    body = json.dumps({"method": method, "params": params or {}}).encode("utf-8")
    req = urllib.request.Request(CFG["rpc_url"].rstrip("/"), data=body, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=CFG["timeout"]) as resp:
        raw = resp.read(8 * 1024 * 1024)
    res = json.loads(raw.decode("utf-8"))
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or "rpc error")
    return res.get("result")

out = {"info": None, "utxos": [], "blocks": []}
info = call("info")
out["info"] = {"height": info.get("height"), "pruned_below_height": info.get("pruned_below_height") or 0, "coinbase_maturity": info.get("coinbase_maturity") or 24}

if CFG.get("want_utxos"):
    u = call("utxos", {"addr_hashes": CFG.get("addr_hashes") or []}) or []
    cu = []
    for item in u:
        if not isinstance(item, dict):
            continue
        uo = (item.get("utxo") or {})
        oo = (uo.get("output") or {})
        ah = oo.get("addr_hash")
        if isinstance(ah, list) and len(ah) == 32:
            ah_hex = bytes(int(b) & 255 for b in ah).hex()
        elif isinstance(ah, str) and len(ah) == 64:
            ah_hex = ah.lower()
        else:
            continue
        op = item.get("outpoint") or {}
        cu.append({"hash": ah_hex, "amt": int(oo.get("amount") or 0), "mature": bool(item.get("mature", True)), "cb": bool(uo.get("is_coinbase")), "height": int(op.get("height") or 0)})
    out["utxos"] = cu

fh = CFG.get("from_h")
cnt = int(CFG.get("count") or 0)
if fh is not None and cnt > 0:
    for h in range(int(fh), int(fh) + cnt):
        try:
            b = call("get_block", {"height": h, "verbose": True})
        except Exception:
            continue
        if not isinstance(b, dict):
            continue
        txs = []
        for tx in (b.get("txs") or []):
            ins = []
            for i in (tx.get("inputs") or []):
                ah = i.get("addr_hash") if isinstance(i, dict) else None
                if isinstance(ah, str) and len(ah) == 64:
                    ins.append([ah.lower(), int(i.get("amount") or 0)])
            outs = []
            for o in (tx.get("outputs") or []):
                ah = o.get("addr_hash") if isinstance(o, dict) else None
                if isinstance(ah, str) and len(ah) == 64:
                    outs.append([ah.lower(), int(o.get("amount") or 0)])
            txs.append([str(tx.get("txid") or ""), 1 if tx.get("is_coinbase") else 0, ins, outs])
        out["blocks"].append({"h": int(b.get("height") or h), "hash": str(b.get("hash") or ""), "ts": int(b.get("timestamp") or 0), "txs": txs})
print(json.dumps(out))
"""


def make_ssh_fetchers(target: Any) -> tuple[Callable[[list[str]], tuple[dict[str, Any], list[dict[str, Any]]]], Callable[[int, int], list[dict[str, Any]]]]:
    from .collector import _run_ssh_stdin

    def call_remote(mode: str, from_h: int | None, count: int, addr_hashes: list[str]) -> dict[str, Any]:
        cfg_payload = {
            "rpc_url": (target.rpc_url or "http://127.0.0.1:18332").strip().rstrip("/"),
            "data_dir": str(target.node_data_dir) if target.node_data_dir else "",
            "cookie_file": str(target.rpc_cookie_file) if target.rpc_cookie_file else "",
            "addr_hashes": addr_hashes,
            "want_utxos": mode == "state",
            "from_h": from_h if mode == "blocks" else None,
            "count": count if mode == "blocks" else 0,
            "timeout": min(20, max(8, int(target.timeout or 15))),
        }
        script = _REMOTE_PRIV_SCRIPT.replace("__CFG_JSON_STR__", json.dumps(json.dumps(cfg_payload)))
        raw = _run_ssh_stdin(target.ssh_host, script, ["python3", "-"], max(25, int(target.timeout or 15)))
        return json.loads(raw.strip())

    def get_state(hashes: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        d = call_remote("state", None, 0, hashes)
        return d.get("info") or {}, d.get("utxos") or []

    def get_blocks(from_h: int, count: int) -> list[dict[str, Any]]:
        d = call_remote("blocks", from_h, count, [])
        return d.get("blocks") or []

    return get_state, get_blocks


def make_local_fetchers(target: Any) -> tuple[Callable[[list[str]], tuple[dict[str, Any], list[dict[str, Any]]]], Callable[[int, int], list[dict[str, Any]]]]:
    from .collector import detect_local_node_data_dir
    from .rpc import ScrupleRpcClient

    def make_client() -> ScrupleRpcClient:
        ddir = target.node_data_dir or detect_local_node_data_dir()
        return ScrupleRpcClient(rpc_url=target.rpc_url, data_dir=ddir, cookie_file=target.rpc_cookie_file, timeout=min(20, max(8, int(target.timeout or 15))))

    cli = make_client()

    def get_state(hashes: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        info = cli.call("info")
        u = cli.call("utxos", {"addr_hashes": hashes}) or []
        return info, compact_utxos(u)

    def get_blocks(from_h: int, count: int) -> list[dict[str, Any]]:
        out = []
        for h in range(from_h, from_h + count):
            b = cli.call("get_block", {"height": h, "verbose": True})
            if isinstance(b, dict):
                out.append(slim_block_local(b))
        return out

    return get_state, get_blocks


class PrivateIndexer:
    """SQLite block-delta wallet indexer with reorg rollback and exact balance history."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=15)
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        c = self.conn
        c.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS blocks(h INTEGER PRIMARY KEY, hash TEXT, ts INTEGER);
            CREATE TABLE IF NOT EXISTS events(
                wallet_hash TEXT, block_h INTEGER, block_ts INTEGER, tx_index INTEGER,
                txid TEXT, kind TEXT, net_grains INTEGER, gross_recv INTEGER, gross_sent INTEGER,
                PRIMARY KEY(wallet_hash, block_h, tx_index)
            );
            CREATE INDEX IF NOT EXISTS idx_ev_bts ON events(block_ts);
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
            """
        )
        c.commit()

    def _meta_get(self, k: str, default: str | None = None) -> str | None:
        r = self.conn.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else default

    def _meta_set(self, k: str, v: Any) -> None:
        self.conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)", (k, str(v)))

    def run_once(
        self,
        addresses: list[str],
        labels: list[str],
        get_state: Callable[[list[str]], tuple[dict[str, Any], list[dict[str, Any]]]],
        get_blocks: Callable[[int, int], list[dict[str, Any]]],
        max_blocks_per_run: int = 2500,
    ) -> dict[str, Any]:
        if not addresses:
            raise ValueError("no private wallet addresses configured")
        hashes: list[str] = []
        addr_by_hash: dict[str, str] = {}
        label_by_hash: dict[str, str] = {}
        for i, a in enumerate(addresses):
            _net, ver, hh = parse_scruple_address(a)
            if hh not in addr_by_hash:
                hashes.append(hh)
                addr_by_hash[hh] = a.strip()
                lbl = labels[i].strip() if i < len(labels) and labels[i] and labels[i].strip() else f"Wallet {len(hashes)}"
                label_by_hash[hh] = lbl[:48]
        ver_by_hash = {parse_scruple_address(a)[2]: parse_scruple_address(a)[1] for a in addresses}
        wanted = set(hashes)

        info, utxos_c = get_state(hashes)
        tip = int(info.get("height") or 0)
        pruned_b = int(info.get("pruned_below_height") or 0)
        maturity = int(info.get("coinbase_maturity") or 24)

        cov_start_str = self._meta_get("coverage_start_height")
        idx_h_str = self._meta_get("indexed_height")

        if idx_h_str is None:
            cov_start = max(1, pruned_b + 1)
            indexed_h = cov_start - 1
            self._meta_set("coverage_start_height", cov_start)
            self._meta_set("indexed_height", indexed_h)
            self.conn.commit()
        else:
            cov_start = int(cov_start_str or (pruned_b + 1))
            indexed_h = int(idx_h_str)
            # reorg check on recent indexed window (up to 16 blocks)
            chk_from = max(cov_start, indexed_h - 15)
            if indexed_h >= chk_from:
                fetched_chk = get_blocks(chk_from, indexed_h - chk_from + 1)
                fmap = {int(b["h"]): str(b.get("hash") or "") for b in fetched_chk}
                common_h = chk_from - 1
                for hh in range(indexed_h, chk_from - 1, -1):
                    r = self.conn.execute("SELECT hash FROM blocks WHERE h=?", (hh,)).fetchone()
                    if r and fmap.get(hh) and r[0] == fmap[hh]:
                        common_h = hh
                        break
                if common_h < indexed_h:
                    self.conn.execute("DELETE FROM events WHERE block_h > ?", (common_h,))
                    self.conn.execute("DELETE FROM blocks WHERE h > ?", (common_h,))
                    indexed_h = common_h
                    self._meta_set("indexed_height", indexed_h)
                    self.conn.commit()

        # Index forward up to max_blocks_per_run per cycle
        target_max_h = min(tip, (indexed_h + max_blocks_per_run))
        cur_h = indexed_h + 1
        max_indexed = indexed_h
        while cur_h <= target_max_h:
            chunk_n = min(200, target_max_h - cur_h + 1)
            blist = get_blocks(cur_h, chunk_n)
            if not blist:
                break
            for b in sorted(blist, key=lambda x: int(x["h"])):
                bh = int(b["h"])
                if bh < cov_start or bh > target_max_h:
                    continue
                bts = int(b.get("ts") or 0)
                bhash = str(b.get("hash") or "")
                self.conn.execute("INSERT OR REPLACE INTO blocks(h, hash, ts) VALUES(?,?,?)", (bh, bhash, bts))
                # accumulate per-wallet per-tx deltas in this block
                for tx_index, tx in enumerate(b.get("txs") or []):
                    txid = str(tx[0]) if len(tx) > 0 else ""
                    cb_flag = bool(tx[1]) if len(tx) > 1 else False
                    ins = tx[2] if len(tx) > 2 else []
                    outs = tx[3] if len(tx) > 3 else []
                    per_w: dict[str, list[int]] = {}
                    for pair in ins:
                        if isinstance(pair, list) and len(pair) >= 2 and pair[0] in wanted:
                            wh = pair[0]
                            st = per_w.setdefault(wh, [0, 0])
                            st[1] += int(pair[1])  # gross_sent
                    for pair in outs:
                        if isinstance(pair, list) and len(pair) >= 2 and pair[0] in wanted:
                            wh = pair[0]
                            st = per_w.setdefault(wh, [0, 0])
                            st[0] += int(pair[1])  # gross_recv
                    for wh, (gr, gs) in per_w.items():
                        if gr <= 0 and gs <= 0:
                            continue
                        net = gr - gs
                        kind = "mined" if cb_flag else ("received" if (net > 0 and gs == 0) else ("sent" if net < 0 else "self"))
                        self.conn.execute(
                            "INSERT OR REPLACE INTO events(wallet_hash, block_h, block_ts, tx_index, txid, kind, net_grains, gross_recv, gross_sent) VALUES(?,?,?,?,?,?,?,?,?)",
                            (wh, bh, bts, tx_index, txid, kind, net, gr, gs),
                        )
                max_indexed = max(max_indexed, bh)
            self._meta_set("indexed_height", max_indexed)
            self._meta_set("pruned_below_height", pruned_b)
            self.conn.commit()
            cur_h = max(cur_h, max((int(b["h"]) for b in blist), default=cur_h) + 1)
            indexed_h = max_indexed

        # refresh coverage_start from meta in case initial unset
        cov_start = int(self._meta_get("coverage_start_height") or cov_start)

        # Live balances from UTXOs (authoritative)
        bal_m: dict[str, int] = {wh: 0 for wh in hashes}
        bal_i: dict[str, int] = {wh: 0 for wh in hashes}
        cnt_u: dict[str, int] = {wh: 0 for wh in hashes}
        im_list: dict[str, list[dict[str, Any]]] = {wh: [] for wh in hashes}
        for u in utxos_c:
            wh = u["hash"]
            if wh not in bal_m:
                continue
            cnt_u[wh] += 1
            if u["mature"]:
                bal_m[wh] += int(u["amt"])
            else:
                amt = int(u["amt"])
                bal_i[wh] += amt
                left = max(0, maturity - (tip + 1 - int(u["height"])))
                im_list[wh].append({"height": int(u["height"]), "amount_grains": amt, "blocks_left": left, "maturity": maturity})

        now_ts = int(time.time())
        win24_ts = now_ts - 86400
        win7_ts = now_ts - 7 * 86400

        wallets_out = []
        for wh in hashes:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(CASE WHEN gross_recv>0 THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN gross_sent>0 THEN 1 ELSE 0 END),0), COALESCE(SUM(gross_recv),0), COALESCE(SUM(gross_sent),0) FROM events WHERE wallet_hash=?",
                (wh,),
            ).fetchone()
            w24 = self.conn.execute("SELECT COALESCE(SUM(net_grains),0) FROM events WHERE wallet_hash=? AND block_ts>=?", (wh, win24_ts)).fetchone()[0]
            w7 = self.conn.execute("SELECT COALESCE(SUM(net_grains),0) FROM events WHERE wallet_hash=? AND block_ts>=?", (wh, win7_ts)).fetchone()[0]
            wallets_out.append({
                "hash": wh, "address": addr_by_hash[wh], "label": label_by_hash[wh],
                "version": ver_by_hash.get(wh, 1), "multisig": ver_by_hash.get(wh, 1) == 2,
                "mature_grains": bal_m[wh], "immature_grains": bal_i[wh],
                "combined_grains": bal_m[wh] + bal_i[wh],
                "utxos": cnt_u[wh], "immature": sorted(im_list[wh], key=lambda d: d["height"]),
                "recv_txs": int(row[0] or 0), "sent_txs": int(row[1] or 0),
                "gross_recv_grains": int(row[2] or 0), "gross_sent_grains": int(row[3] or 0),
                "net_24h_grains": int(w24 or 0), "net_7d_grains": int(w7 or 0),
            })

        p24 = self.conn.execute("SELECT COALESCE(SUM(net_grains),0) FROM events WHERE block_ts>=?", (win24_ts,)).fetchone()[0]
        p7 = self.conn.execute("SELECT COALESCE(SUM(net_grains),0) FROM events WHERE block_ts>=?", (win7_ts,)).fetchone()[0]
        # Note: portfolio net over tracked wallets summed across all rows cancels internal wallet-to-wallet transfers automatically.
        # Excludes 'self' rows only when net==0 (they contribute 0 anyway), so sums are exact external flows.

        # Balance series: exact reconstruction from current balance minus net after each block
        net_by_block: dict[int, dict[str, int]] = {}
        tot_net: dict[str, int] = {wh: 0 for wh in hashes}
        for bh, wh, ns in self.conn.execute("SELECT block_h, wallet_hash, SUM(net_grains) FROM events GROUP BY block_h, wallet_hash").fetchall():
            net_by_block.setdefault(int(bh), {})[str(wh)] = int(ns)
            tot_net[str(wh)] = tot_net.get(str(wh), 0) + int(ns)
        bal_now_all = {wh: bal_m[wh] + bal_i[wh] for wh in hashes}
        bal_cur = {wh: bal_now_all[wh] - tot_net.get(wh, 0) for wh in hashes}

        block_rows = self.conn.execute("SELECT h, ts FROM blocks WHERE h>=? AND h<=? ORDER BY h ASC", (cov_start, max_indexed)).fetchall()
        series: list[dict[str, Any]] = []
        # downsample block indices to <= 180 points plus last
        n_b = len(block_rows)
        if n_b > 0:
            idxs = sorted({min(n_b - 1, int(i * n_b / 180)) for i in range(180)} | {n_b - 1})
            # forward walk all blocks for exact cumulative balance, sampling at idxs
            sample_set = set(idxs)
            for bi, (bh, bts) in enumerate(block_rows):
                for wh, delta in net_by_block.get(int(bh), {}).items():
                    bal_cur[wh] = bal_cur.get(wh, 0) + delta
                if bi in sample_set:
                    series.append({"t": int(bts), "v": {wh: bal_cur[wh] for wh in hashes}})
        # append final point at current tip / now so curve reaches live balance
        series.append({"t": now_ts, "v": bal_now_all})

        activity_rows = self.conn.execute(
            "SELECT wallet_hash, block_h, block_ts, txid, kind, net_grains, gross_recv, gross_sent FROM events ORDER BY block_h DESC, tx_index DESC LIMIT 500"
        ).fetchall()
        activity = []
        for wh, bh, bts, txid, kind, net, gr, gs in activity_rows:
            activity.append({
                "hash": wh, "label": label_by_hash.get(wh, "Wallet"), "address": addr_by_hash.get(wh, ""),
                "block_h": int(bh), "timestamp": int(bts), "txid": txid, "kind": kind,
                "net_grains": int(net), "gross_recv": int(gr), "gross_sent": int(gs),
            })

        iso_now = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pruned_note = (
            f"Indexed blocks {cov_start:,}–{max_indexed:,} from node blocks; pruned node has block bodies from {pruned_b + 1:,}. All current UTXO balances complete on-chain; older spent txs pre-pruning are not indexed."
            if pruned_b > 0 and cov_start <= pruned_b + 1
            else f"Indexed blocks {cov_start:,}–{max_indexed:,}; all current UTXO balances complete on-chain."
        )

        return {
            "private_schema": "private_wallets_v1",
            "collected_at": iso_now,
            "computed_ts": now_ts,
            "height": tip,
            "indexed_to_height": max_indexed,
            "coverage": {
                "indexed_from_height": cov_start, "indexed_to_height": max_indexed,
                "pruned_below_height": pruned_b, "pruned": pruned_b > 0,
                "note": pruned_note,
            },
            "totals": {
                "mature_grains": sum(bal_m.values()), "immature_grains": sum(bal_i.values()),
                "combined_grains": sum(bal_m.values()) + sum(bal_i.values()),
                "net_24h_grains": int(p24 or 0), "net_7d_grains": int(p7 or 0),
                "wallets_count": len(wallets_out),
            },
            "wallets": wallets_out,
            "balance_series": series,
            "activity": activity,
        }


def build_and_push_private_snapshot(target: Any, cfg: Any) -> dict[str, Any] | None:
    """Build private snapshot on collector (local SQLite), write local file + push sidecar."""
    from .collector import push_record

    if not getattr(cfg, "private_wallets_enabled", False) or not getattr(cfg, "private_wallets_addresses", None):
        return None
    log_dir = Path(target.log_dir) if target.log_dir else Path("data/logs")
    db_path = log_dir.parent / "private_wallets_index.sqlite3"
    if target.transport == "ssh" and target.ssh_host:
        get_state, get_blocks = make_ssh_fetchers(target)
    else:
        get_state, get_blocks = make_local_fetchers(target)

    idx = PrivateIndexer(db_path)
    try:
        snap = idx.run_once(cfg.private_wallets_addresses, getattr(cfg, "private_wallets_labels", []) or [], get_state, get_blocks)
    finally:
        idx.close()

    # local file for same-machine local server (chmod 600, outside log_dir)
    fpath = log_dir.parent / "private_wallets_snapshot.json"
    try:
        fpath.parent.mkdir(parents=True, exist_ok=True)
        tmp = fpath.with_name(fpath.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(snap, separators=(",", ":")), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, fpath)
        try:
            os.chmod(fpath, 0o600)
        except OSError:
            pass
    except OSError:
        pass

    push_url = (getattr(cfg, "collector_push_url", "") or "").strip()
    if push_url:
        if push_url.endswith("/api/v1/ingest"):
            p_url = push_url[: -len("/api/v1/ingest")] + "/api/v1/ingest/private-activity"
        elif "/api/v1/ingest" in push_url:
            p_url = push_url.replace("/api/v1/ingest", "/api/v1/ingest/private-activity")
        else:
            p_url = push_url.rstrip("/") + "/api/v1/ingest/private-activity"
        push_record(
            snap, push_url=p_url, rig_id=target.rig_id,
            token=getattr(cfg, "collector_push_token", "") or "",
            timeout=20,
            allow_insecure_http=bool(getattr(cfg, "collector_allow_insecure_http_push", False)),
            log_key=None,
        )
    return snap
