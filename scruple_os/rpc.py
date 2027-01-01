"""Read-only Scruple JSON-RPC client and PoW/epoch helpers."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .crypto import mask_address, parse_scruple_address

GRAINS_PER_XSL = 100_000_000
TARGET_BLOCK_TIME_SECS = 300.0
RANDOMX_EPOCH_BLOCKS = 2048
MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "RPC redirect blocked", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)

READ_ONLY_METHODS = frozenset(
    {"info", "peers", "mempool", "get_headers", "utxos", "address_history"}
)


class RpcSecurityError(RuntimeError):
    """Raised if a caller attempts a non-read-only RPC method or unsafe URL."""


class RpcError(RuntimeError):
    """Raised when a Scruple JSON-RPC request fails or returns an error."""


def bits_to_difficulty_hashes(target_bits: str | int | None) -> float | None:
    """Convert Scruple compact target_bits (e.g. '0x1d01529d') to expected hashes per block."""
    if target_bits is None:
        return None
    try:
        bits = int(target_bits, 16) if isinstance(target_bits, str) else int(target_bits)
    except (TypeError, ValueError):
        return None
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x00FFFFFF
    if exp == 0 or exp > 32 or mant == 0 or (mant & 0x00800000) != 0:
        return None
    if exp >= 3:
        target = mant << (8 * (exp - 3))
    else:
        target = mant >> (8 * (3 - exp))
    if target <= 0 or target >= (1 << 256):
        return None
    work = (1 << 256) // (target + 1)
    return float(work)


def epoch_info(height: int | None, epoch_blocks: int = RANDOMX_EPOCH_BLOCKS) -> dict[str, Any]:
    """Compute RandomX epoch rotation progress for a chain height."""
    if height is None or height < 0 or epoch_blocks <= 0:
        return {
            "randomx_epoch": None,
            "randomx_blocks_until_rotation": None,
            "randomx_epoch_progress_pct": None,
        }
    in_epoch = height % epoch_blocks
    return {
        "randomx_epoch": height // epoch_blocks,
        "randomx_blocks_until_rotation": epoch_blocks - in_epoch,
        "randomx_epoch_progress_pct": round((in_epoch / epoch_blocks) * 100.0, 2),
    }


class ScrupleRpcClient:
    """Strictly read-only HTTP JSON-RPC client with automatic .cookie rotation reload."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:18332",
        data_dir: Path | None = None,
        cookie_file: Path | None = None,
        timeout: int = 10,
    ) -> None:
        clean_url = rpc_url.strip().rstrip("/")
        if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
            raise RpcSecurityError("rpc_url must use http:// or https://")
        self.rpc_url = clean_url
        self.data_dir = data_dir
        self.cookie_file = cookie_file
        self.timeout = timeout
        self._cached_cookie: str | None = None

    def _cookie_path(self) -> Path | None:
        if self.cookie_file is not None:
            return self.cookie_file
        if self.data_dir is not None:
            return self.data_dir / ".cookie"
        return None

    def _load_cookie(self, force_reload: bool = False) -> str | None:
        if self._cached_cookie is not None and not force_reload:
            return self._cached_cookie
        path = self._cookie_path()
        if path is None or not path.exists():
            return None
        try:
            token = path.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not token:
            return None
        self._cached_cookie = token
        return token

    def _post_once(self, payload_bytes: bytes, cookie: str | None) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if cookie:
            auth_b64 = base64.b64encode(f":{cookie}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {auth_b64}"
        req = urllib.request.Request(
            self.rpc_url, data=payload_bytes, method="POST", headers=headers
        )
        with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout) as resp:
            raw_bytes = resp.read(MAX_RPC_RESPONSE_BYTES + 1)
        if len(raw_bytes) > MAX_RPC_RESPONSE_BYTES:
            raise RpcError("RPC response exceeded maximum size")
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise RpcError("RPC response was not a JSON object")
        return data

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        """Execute a strictly allowlisted read-only Scruple JSON-RPC method."""
        if method not in READ_ONLY_METHODS:
            raise RpcSecurityError(
                f"RPC method {method!r} blocked by read-only allowlist"
            )
        if params is not None and not isinstance(params, dict):
            raise ValueError("Scruple RPC params must be a JSON object")

        body = json.dumps({"method": method, "params": params or {}}).encode("utf-8")
        cookie = self._load_cookie(force_reload=False)

        try:
            resp = self._post_once(body, cookie)
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                new_cookie = self._load_cookie(force_reload=True)
                if new_cookie and new_cookie != cookie:
                    try:
                        resp = self._post_once(body, new_cookie)
                    except urllib.error.HTTPError as retry_exc:
                        raise RpcError(f"RPC HTTP {retry_exc.code} on {method}") from None
                    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as retry_exc:
                        raise RpcError(f"RPC request failed on {method}: {retry_exc}") from None
                else:
                    raise RpcError(f"RPC HTTP 401 unauthorized on {method}") from None
            else:
                raise RpcError(f"RPC HTTP {exc.code} on {method}") from None
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise RpcError(f"RPC request failed on {method}: {exc}") from None

        if not resp.get("ok"):
            err_msg = resp.get("error") or "unknown RPC error"
            raise RpcError(f"RPC {method} error: {err_msg}")
        return resp.get("result")


def build_node_snapshot(
    info: dict[str, Any],
    mempool: dict[str, Any] | None = None,
    headers: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble a normalized node telemetry snapshot from raw RPC payloads."""
    mempool = mempool if isinstance(mempool, dict) else {}
    avg_block_time_secs: float | None = None
    last_block_ts: int | None = None
    if isinstance(headers, list) and headers:
        sorted_h = sorted(
            [h for h in headers if isinstance(h, dict) and "height" in h and "timestamp" in h],
            key=lambda h: int(h["height"]),
        )
        if sorted_h:
            last_block_ts = int(sorted_h[-1]["timestamp"])
            if len(sorted_h) >= 2:
                dh = int(sorted_h[-1]["height"]) - int(sorted_h[0]["height"])
                dt = int(sorted_h[-1]["timestamp"]) - int(sorted_h[0]["timestamp"])
                if dh > 0 and dt >= 0:
                    avg_block_time_secs = round(dt / dh, 2)

    height = info.get("height")
    target_bits = info.get("next_target_bits")
    diff_hashes = bits_to_difficulty_hashes(target_bits)
    net_hps = (
        round(diff_hashes / TARGET_BLOCK_TIME_SECS, 2)
        if diff_hashes is not None
        else None
    )
    ep = epoch_info(int(height) if height is not None else None)

    recent_blocks: list[dict[str, Any]] = []
    if isinstance(headers, list):
        hs = sorted(
            [h for h in headers if isinstance(h, dict) and "height" in h and "timestamp" in h],
            key=lambda h: int(h["height"]),
            reverse=True,
        )
        for h in hs[:12]:
            item: dict[str, Any] = {"height": int(h["height"]), "timestamp": int(h["timestamp"])}
            if h.get("hash"):
                item["hash"] = str(h["hash"])[:80]
            for k in ("tx_count", "bytes"):
                if isinstance(h.get(k), int):
                    item[k] = int(h[k])
            recent_blocks.append(item)

    mempool_txs: list[dict[str, Any]] = []
    raw_txs = mempool.get("txs") if isinstance(mempool, dict) else None
    if isinstance(raw_txs, list):
        for tx in raw_txs[:20]:
            if not isinstance(tx, dict):
                continue
            row: dict[str, Any] = {}
            for key in ("txid", "hash", "id"):
                if isinstance(tx.get(key), str) and tx[key]:
                    row["txid"] = tx[key][:80]
                    break
            for src_keys, dst in (("fee_grains fee", "fee_grains"), ("bytes size size_bytes vsize", "bytes"), ("fee_per_byte", "fee_per_byte"), ("inputs", "inputs"), ("outputs", "outputs")):
                for sk in src_keys.split():
                    val = tx.get(sk)
                    if isinstance(val, (int, float)) and not isinstance(val, bool):
                        row[dst] = val
                        break
            if row:
                mempool_txs.append(row)

    return {
        "ok": True,
        "network": info.get("network"),
        "height": height,
        "header_height": info.get("header_height"),
        "tip_hash": info.get("tip_hash"),
        "target_bits": target_bits,
        "network_difficulty_hashes": diff_hashes,
        "network_hashrate_hps": net_hps,
        "avg_block_time_secs": avg_block_time_secs,
        "last_block_timestamp": last_block_ts,
        "mempool": mempool.get("count", info.get("mempool_len")),
        "mempool_bytes": mempool.get("bytes", info.get("mempool_bytes")),
        "mempool_txs": mempool_txs,
        "utxo_count": info.get("utxo_count"),
        "pruned_below_height": info.get("pruned_below_height"),
        "peer_count": info.get("connected_peers"),
        "ban_count": info.get("ban_count"),
        "coinbase_maturity": info.get("coinbase_maturity", 24),
        "block_reward_grains": info.get("block_reward", GRAINS_PER_XSL),
        "txindex": bool(info.get("txindex", False)),
        "clock_skew_warnings": int(info.get("clock_skew_warnings") or 0),
        "dsproof_count": int(info.get("dsproof_count") or 0),
        "recent_blocks": recent_blocks,
        **ep,
    }


def fetch_node_snapshot(client: ScrupleRpcClient) -> dict[str, Any]:
    """Query info, mempool, and recent headers from a running Scruple node."""
    info = client.call("info")
    if not isinstance(info, dict):
        raise RpcError("RPC info returned non-object")

    mempool: dict[str, Any] = {}
    try:
        mp = client.call("mempool")
        if isinstance(mp, dict):
            mempool = mp
    except RpcError:
        pass

    headers: list[dict[str, Any]] | None = None
    try:
        hdrs_resp = client.call("get_headers", {"count": 24})
        raw_h = (hdrs_resp or {}).get("headers") if isinstance(hdrs_resp, dict) else None
        if isinstance(raw_h, list):
            headers = raw_h
    except RpcError:
        pass

    return build_node_snapshot(info, mempool=mempool, headers=headers)


def build_watch_only_snapshot(
    addresses: list[str],
    utxos_raw: Any,
    hist_raw: Any,
    chain_height: int | None,
    coinbase_maturity: int = 24,
    mask: bool = True,
    history_limit: int = 15,
    extra_addresses: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble sanitized watch-only UTXO, maturity, and history snapshot."""
    extras = [a for a in (extra_addresses or []) if a not in addresses]
    display_addrs = [mask_address(addr) if mask else addr.strip() for addr in addresses]
    if not isinstance(utxos_raw, list):
        utxos_raw = []

    def _item_hash(it: Any) -> str | None:
        if not isinstance(it, dict):
            return None
        out = ((it.get("utxo") or {}).get("output") or {})
        ah = out.get("addr_hash")
        if isinstance(ah, (list, tuple)) and len(ah) == 32:
            try:
                return bytes(int(b) & 0xFF for b in ah).hex()
            except (TypeError, ValueError):
                return None
        if isinstance(ah, str) and len(ah) == 64:
            return ah.lower()
        return None

    watch_hash_set = set()
    for a in addresses:
        try:
            watch_hash_set.add(parse_scruple_address(a)[2])
        except ValueError:
            pass
    extra_hash_set = set()
    for a in extras:
        try:
            extra_hash_set.add(parse_scruple_address(a)[2])
        except ValueError:
            pass

    mature_grains = 0
    immature_grains = 0
    watch_utxo_count = 0
    immature_blocks: list[dict[str, Any]] = []

    for item in utxos_raw:
        if not isinstance(item, dict):
            continue
        outpoint = item.get("outpoint") or {}
        utxo = item.get("utxo") or {}
        output = utxo.get("output") or {}
        ih = _item_hash(item)
        if ih is not None and ih in extra_hash_set and ih not in watch_hash_set:
            continue
        amount = int(output.get("amount") or 0)
        watch_utxo_count += 1
        is_mature = bool(item.get("mature", True))
        is_cb = bool(utxo.get("is_coinbase", False))
        op_height = int(outpoint.get("height") or 0)
        if is_mature:
            mature_grains += amount
        else:
            immature_grains += amount
            maturity_target = op_height + coinbase_maturity
            if chain_height is not None:
                blocks_rem = max(0, maturity_target - (chain_height + 1))
                confs = max(0, (chain_height + 1) - op_height)
            else:
                blocks_rem = None
                confs = None
            immature_blocks.append(
                {
                    "height": op_height,
                    "amount_grains": amount,
                    "amount_xsl": round(amount / GRAINS_PER_XSL, 8),
                    "confirmations": confs,
                    "blocks_remaining": blocks_rem,
                    "maturity_target": maturity_target,
                    "coinbase": is_cb,
                }
            )

    immature_blocks.sort(key=lambda b: b["height"], reverse=True)

    recent_events: list[dict[str, Any]] = []
    if isinstance(hist_raw, list):
        for entry in hist_raw[:history_limit]:
            if not isinstance(entry, dict):
                continue
            txid = str(entry.get("txid") or "")
            txid_short = f"{txid[:8]}...{txid[-6:]}" if len(txid) > 16 else txid
            amt_grains = int(entry.get("amount") or 0)
            recent_events.append(
                {
                    "txid_short": txid_short,
                    "direction": entry.get("direction"),
                    "amount_grains": amt_grains,
                    "amount_xsl": round(amt_grains / GRAINS_PER_XSL, 8),
                    "fee_grains": int(entry.get("fee") or 0),
                    "block_height": entry.get("block_height"),
                    "timestamp": entry.get("timestamp"),
                    "confirmations": int(entry.get("confirmations") or 0),
                    "coinbase": bool(entry.get("coinbase", False)),
                }
            )

    total_grains = mature_grains + immature_grains
    summary_addr = (
        display_addrs[0]
        if len(display_addrs) == 1
        else f"{display_addrs[0]} (+{len(display_addrs) - 1})"
    )

    coinbase_utxos: list[dict[str, Any]] = []
    if not mask:
        for item in utxos_raw:
            if not isinstance(item, dict):
                continue
            u = item.get("utxo") or {}
            if not u.get("is_coinbase"):
                continue
            ih = _item_hash(item)
            op = item.get("outpoint") or {}
            try:
                hgt = int(op.get("height"))
                oi = int(op.get("out_index") or 0)
                amt = int((u.get("output") or {}).get("amount") or 0)
            except (TypeError, ValueError):
                continue
            if ih is not None:
                coinbase_utxos.append({"hash": ih, "height": hgt, "out_index": oi, "amount_grains": amt})
        coinbase_utxos.sort(key=lambda d: -int(d["height"]))

    per_address: list[dict[str, Any]] = []
    if not mask:
        bal_by_hash: dict[str, int] = {}
        cnt_by_hash: dict[str, int] = {}
        for item in utxos_raw:
            ih = _item_hash(item)
            if ih is None:
                continue
            out_o = ((item.get("utxo") or {}).get("output") or {})
            try:
                amt = int(out_o.get("amount") or 0)
            except (TypeError, ValueError):
                continue
            bal_by_hash[ih] = bal_by_hash.get(ih, 0) + amt
            cnt_by_hash[ih] = cnt_by_hash.get(ih, 0) + 1
        track_entries: list[tuple[str, int, str]] = []
        seen_th: set[str] = set()
        for a in list(addresses) + extras:
            try:
                _net, ver, hh = parse_scruple_address(a)
            except ValueError:
                continue
            if hh in seen_th:
                continue
            seen_th.add(hh)
            track_entries.append((hh, ver, a.strip()))
        for hh, ver, a_str in track_entries:
            per_address.append({
                "hash": hh,
                "address": a_str,
                "version": ver,
                "balance_grains": bal_by_hash.get(hh, 0),
                "utxos": cnt_by_hash.get(hh, 0),
            })
        per_address.sort(key=lambda d: (-int(d["balance_grains"]), str(d["hash"])))

    out = {
        "ok": True,
        "configured": True,
        "masked": mask,
        "addresses": display_addrs,
        "masked_address": summary_addr,
        "utxo_count": watch_utxo_count,
        "mature_grains": mature_grains,
        "mature_xsl": round(mature_grains / GRAINS_PER_XSL, 8),
        "immature_grains": immature_grains,
        "immature_xsl": round(immature_grains / GRAINS_PER_XSL, 8),
        "total_grains": total_grains,
        "total_xsl": round(total_grains / GRAINS_PER_XSL, 8),
        "immature_blocks": immature_blocks,
        "recent_events": recent_events,
    }
    if per_address:
        out["per_address"] = per_address
    if coinbase_utxos:
        out["coinbase_utxos"] = coinbase_utxos
    return out


def fetch_watch_only_snapshot(
    client: ScrupleRpcClient,
    addresses: list[str],
    chain_height: int | None,
    coinbase_maturity: int = 24,
    mask: bool = True,
    history_limit: int = 15,
    extra_addresses: list[str] | None = None,
) -> dict[str, Any]:
    """Query watch-only UTXOs, coinbase maturity countdowns, and sanitized history."""
    extras = [a for a in (extra_addresses or []) if a not in addresses]
    if not addresses and not extras:
        return {"ok": False, "configured": False}

    addr_hashes: list[str] = []
    seen_hashes: set[str] = set()
    for addr in list(addresses) + extras:
        _, _, h = parse_scruple_address(addr)
        if h not in seen_hashes:
            seen_hashes.add(h)
            addr_hashes.append(h)
    watch_hashes = [parse_scruple_address(a)[2] for a in addresses]

    utxos_raw = client.call("utxos", {"addr_hashes": addr_hashes})
    hist_raw: Any = None
    if watch_hashes:
        try:
            hist_raw = client.call(
                "address_history",
                {"addr_hashes": watch_hashes, "include_mempool": True, "limit": history_limit},
            )
        except RpcError:
            hist_raw = None

    return build_watch_only_snapshot(
        addresses=addresses,
        utxos_raw=utxos_raw,
        hist_raw=hist_raw,
        chain_height=chain_height,
        coinbase_maturity=coinbase_maturity,
        mask=mask,
        history_limit=history_limit,
        extra_addresses=extras,
    )
