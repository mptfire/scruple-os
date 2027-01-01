"""Server-side cached Scruple rich-list snapshot + wallet position/lookup logic.

The snapshot JSON is fetched server-side only (browser stays on our origin under
strict CSP). Wallet balances come from our own node's pushed watch-only UTXO
snapshot (`per_address`), joined by canonical `addr_hash_hex` so bech32m `xsl1p...`
and legacy `xsl1:...` strings match the same address.
"""

from __future__ import annotations

import bisect
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .crypto import is_valid_scruple_address, parse_scruple_address

UPSTREAM_URL = "https://richlist.hashboards.com/data/richlist.json"
CACHE_FILENAME = "richlist.json"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
REFRESH_TTL_SECS = 30.0
RETRY_BACKOFF_SECS = 15.0
FETCH_TIMEOUT_SECS = 10.0
USER_AGENT = "Mozilla/5.0 (compatible; ScrupleOS-richlist)"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant refused: {value}")


def validate_richlist(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("rich list is not a JSON object")
    for k in ("height", "supply", "addresses"):
        if not isinstance(data.get(k), int) or data[k] < 0:
            raise ValueError(f"invalid richlist field {k}")
    top = data.get("top")
    if not isinstance(top, list) or not top:
        raise ValueError("richlist top list missing")
    for r in top[:5]:
        if not isinstance(r, dict) or not isinstance(r.get("balance"), int) or not r.get("address"):
            raise ValueError("invalid richlist top row")
    if not isinstance(data.get("distribution"), list):
        raise ValueError("richlist distribution missing")
    trends = data.get("trends")
    mining = data.get("mining")
    if not isinstance(trends, dict) or not isinstance(trends.get("points"), list):
        raise ValueError("richlist trends missing")
    if not isinstance(mining, dict) or not isinstance(mining.get("spans"), list):
        raise ValueError("richlist mining missing")
    return data


def fetch_upstream_richlist(url: str = UPSTREAM_URL, timeout: float = FETCH_TIMEOUT_SECS) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        method="GET",
    )
    with _OPENER.open(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if not (200 <= int(status) < 300):
            raise ValueError(f"upstream HTTP {status}")
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("rich list response too large")
    data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    return validate_richlist(data)


class TopIndex:
    """Precomputed lookup structures for one snapshot (rebuilt only when snapshot changes)."""

    def __init__(self, snapshot: dict[str, Any]) -> None:
        self.snapshot = snapshot
        self.top: list[dict[str, Any]] = snapshot.get("top") or []
        self.top_count = len(self.top)
        self.funded_total = int(snapshot.get("addresses") or self.top_count)
        self.by_hash: dict[str, dict[str, Any]] = {}
        balances: list[int] = []
        for row in self.top:
            try:
                _, _, hh = parse_scruple_address(str(row["address"]))
            except (ValueError, KeyError, TypeError):
                continue
            self.by_hash[hh] = row
            balances.append(int(row["balance"]))
        self.asc_balances = sorted(balances)
        self.top10_threshold = int(self.top[9]["balance"]) if len(self.top) >= 10 else None
        self.top100_threshold = int(self.top[99]["balance"]) if len(self.top) >= 100 else None
        self.top1000_threshold = int(self.top[-1]["balance"]) if self.top else None

    def count_greater(self, bal: int) -> int:
        return len(self.asc_balances) - bisect.bisect_right(self.asc_balances, bal)

    def position(self, addr: str, live_entry: dict[str, Any] | None = None) -> dict[str, Any]:
        _net, ver, hh = parse_scruple_address(addr)
        top_row = self.by_hash.get(hh)
        node_bal: int | None = None
        if live_entry is not None and live_entry.get("balance_grains") is not None:
            try:
                node_bal = int(live_entry["balance_grains"])
            except (TypeError, ValueError):
                node_bal = None

        bal: int | None = None
        rank: int | None = None
        rank_known = False
        if top_row is not None:
            snap_bal = int(top_row["balance"])
            if node_bal is not None and node_bal != snap_bal:
                bal = node_bal
                if bal > 0 and (self.top1000_threshold is None or bal >= self.top1000_threshold):
                    rank = self.count_greater(bal) + 1
                    rank_known = True
                # else live balance dropped below published top1000 cutoff -> bounded below
            else:
                bal = snap_bal if node_bal is None else node_bal
                rank = int(top_row["rank"])
                rank_known = True
        else:
            if node_bal is not None:
                bal = node_bal
                if bal > 0 and self.top1000_threshold is not None and bal >= self.top1000_threshold:
                    rank = self.count_greater(bal) + 1
                    rank_known = True

        if rank_known and rank is not None and rank > self.top_count:
            # insertion beyond published list cannot give exact full-network rank -> bound
            rank_known = False
            rank = None

        is_zero = (bal == 0)
        if rank_known and rank is not None and self.funded_total > 0:
            pct_top = round(rank / self.funded_total * 100.0, 2)
        else:
            pct_top = None

        def gap_to(thr: int | None) -> int | None:
            if thr is None or bal is None:
                return None
            return max(0, thr - bal + 1)

        return {
            "hash": hh,
            "address": addr.strip(),
            "version": ver,
            "multisig": bool(top_row.get("multisig")) if top_row else (ver == 2),
            "balance_grains": bal,
            "balance_source": ("node_live" if node_bal is not None else ("snapshot" if top_row else None)),
            "snapshot_balance_grains": int(top_row["balance"]) if top_row else None,
            "utxos": (int(live_entry["utxos"]) if (live_entry and live_entry.get("utxos") is not None) else None),
            "rank_known": rank_known,
            "rank": rank if rank_known else None,
            "rank_bound": (None if (rank_known or is_zero) else f">{self.top_count}"),
            "unfunded": is_zero,
            "percentile_top_pct": pct_top,
            "funded_total": self.funded_total,
            "in_top_file": top_row is not None,
            "ins": top_row.get("ins") if top_row else None,
            "outs": top_row.get("outs") if top_row else None,
            "first_in": top_row.get("first_in") if top_row else None,
            "last_in": top_row.get("last_in") if top_row else None,
            "first_out": top_row.get("first_out") if top_row else None,
            "last_out": top_row.get("last_out") if top_row else None,
            "to_top10_grains": gap_to(self.top10_threshold),
            "to_top100_grains": gap_to(self.top100_threshold),
            "to_top1000_grains": gap_to(self.top1000_threshold),
        }


def _pair_labels(addresses: list[str], labels: list[str], prefix: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for i, a in enumerate(addresses):
        lbl = labels[i].strip() if i < len(labels) and labels[i] and labels[i].strip() else f"{prefix} {i + 1}"
        out.append((str(a), lbl[:48]))
    return out


class RichListCache:
    def __init__(
        self,
        log_dir: Path,
        fetcher: Callable[[], dict[str, Any]] | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.cache_path = Path(log_dir).parent / CACHE_FILENAME
        self.fetcher = fetcher or (lambda: fetch_upstream_richlist())
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        self._mem: dict[str, Any] | None = None
        self._index: TopIndex | None = None
        self._index_digest: str | None = None
        self._fetched_at: float = 0.0
        self._last_attempt: float = 0.0
        self._last_error: str | None = None

    def _index_for(self, snap: dict[str, Any] | None) -> TopIndex | None:
        if not snap:
            return None
        dg = str(snap.get("digest") or snap.get("tip_hash") or "")
        if self._index is None or self._index_digest != dg:
            self._index = TopIndex(snap)
            self._index_digest = dg
        return self._index

    def _load_disk(self) -> None:
        try:
            if self.cache_path.is_file():
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                validate_richlist(data)
                self._mem = data
                self._fetched_at = self.cache_path.stat().st_mtime
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    def _store(self, data: dict[str, Any], now: float) -> None:
        self._mem = data
        self._fetched_at = now
        tmp = self.cache_path.with_name(f"{self.cache_path.name}.{os.getpid()}.tmp")
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, self.cache_path)
        except OSError:
            pass
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    def get(self, rig_height: int | None = None) -> dict[str, Any]:
        now = self._now()
        with self._lock:
            if self._mem is None:
                self._load_disk()
            age = (now - self._fetched_at) if self._fetched_at else None
            need_refresh = (self._mem is None) or (age is not None and age >= REFRESH_TTL_SECS)
            if need_refresh and (now - self._last_attempt) >= RETRY_BACKOFF_SECS:
                self._last_attempt = now
                try:
                    data = self.fetcher()
                    validate_richlist(data)
                    self._store(data, now)
                    self._last_error = None
                except Exception as exc:
                    self._last_error = str(exc)[:160] or exc.__class__.__name__
        up_h = (self._mem or {}).get("height")
        cc = None
        if rig_height is not None and up_h is not None:
            cc = {"rig_height": rig_height, "upstream_height": up_h, "height_diff": int(up_h) - int(rig_height)}
        return {
            "ok": True,
            "source": "upstream rich list snapshot",
            "has_snapshot": self._mem is not None,
            "fetched_at": self._fetched_at or None,
            "cache_age_secs": round(max(0.0, now - self._fetched_at), 1) if self._fetched_at else None,
            "stale_cache": bool(self._last_error and self._mem is not None),
            "error": self._last_error if self._mem is None else None,
            "node_crosscheck": cc,
            "snapshot": self._mem,
        }

    def position_response(
        self,
        *,
        watch_addresses: list[str],
        watch_labels: list[str],
        extra_addresses: list[str],
        extra_labels: list[str],
        latest_rec: dict[str, Any] | None,
        query_addrs: list[str] | None = None,
    ) -> dict[str, Any]:
        # ensure fresh snapshot (non-fatal if unreachable with cache present)
        base = self.get()
        with self._lock:
            idx = self._index_for(self._mem)
        if idx is None:
            return {"ok": False, "has_snapshot": False, "error": base.get("error") or "rich list snapshot unavailable"}

        live_by_hash: dict[str, dict[str, Any]] = {}
        wo = (latest_rec or {}).get("watch_only") or {}
        if not wo.get("masked"):
            for e in (wo.get("per_address") or []):
                if isinstance(e, dict) and e.get("hash"):
                    live_by_hash[str(e["hash"])] = e

        pairs = _pair_labels(watch_addresses, watch_labels, "Watch wallet")
        pairs += _pair_labels(extra_addresses, extra_labels, "Tracked wallet")
        seen: set[str] = set()
        owner_out: list[dict[str, Any]] = []
        for a, lbl in pairs:
            if not is_valid_scruple_address(a):
                continue
            hh = parse_scruple_address(a)[2]
            if hh in seen:
                continue
            seen.add(hh)
            pos = idx.position(a, live_by_hash.get(hh))
            pos["label"] = lbl
            owner_out.append(pos)

        ranks = [p["rank"] for p in owner_out if p.get("rank_known") and p.get("rank")]
        bal_sum = sum(int(p["balance_grains"]) for p in owner_out if p.get("balance_grains") is not None)

        lookups: list[dict[str, Any]] = []
        invalid_lookups: list[str] = []
        for a in (query_addrs or [])[:20]:
            a_clean = (a or "").strip()
            if not is_valid_scruple_address(a_clean):
                invalid_lookups.append(a_clean[:90])
                continue
            hh = parse_scruple_address(a_clean)[2]
            lookups.append(idx.position(a_clean, live_by_hash.get(hh)))

        return {
            "ok": True,
            "has_snapshot": True,
            "snapshot_height": idx.snapshot.get("height"),
            "tip_hash": idx.snapshot.get("tip_hash"),
            "supply_grains": idx.snapshot.get("supply"),
            "funded_total": idx.funded_total,
            "top_count": idx.top_count,
            "thresholds": {
                "top10_grains": idx.top10_threshold,
                "top100_grains": idx.top100_threshold,
                "top1000_grains": idx.top1000_threshold,
            },
            "watch_positions": owner_out,
            "best_rank": min(ranks) if ranks else None,
            "combined_balance_grains": bal_sum,
            "lookup": lookups,
            "invalid_lookups": invalid_lookups,
        }
