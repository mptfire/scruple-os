"""ZUUM-inspired candle skyline data for Scruple (real H/s OHLC from logs).

Candles are grouped by time window into `buckets` slots (empty slots marked empty,
never interpolated across collection gaps). Rising H/s candles stand above the
waterline; falling candles sit below it. Inspection (`inspect`) computes per-worker
and solo average H/s contribution and delta inside a bucket vs the prior equal span.
"""

from __future__ import annotations

import bisect
import os
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import logcrypt
from .storage import _iter_log_files, _log_file_date, _parse_ts, _tail_last_record


def _worker_map(rec: dict[str, Any]) -> dict[str, tuple[float, str, str]]:
    """Dedupe pool_api workers by worker_id -> (hps, label, rig_label)."""
    out: dict[str, tuple[float, str, str]] = {}
    for w in (rec.get("workers") or []):
        if not isinstance(w, dict) or w.get("source") != "pool_api":
            continue
        h = w.get("hashrate_hps")
        if h is None:
            continue
        try:
            hf = float(h)
        except (TypeError, ValueError):
            continue
        wid = str(w.get("worker_id") or "")
        if not wid:
            continue
        rid = str(w.get("rig_id") or "pool").replace("pool/", "")
        plabel = rid.split()[0].replace("'s", "") if rid else "pool"
        prev = out.get(wid)
        if prev is None or hf > prev[0]:
            out[wid] = (hf, wid, plabel)
    return out


def _solo_hps(rec: dict[str, Any]) -> float:
    s = (rec.get("miners") or {}).get("solo") or {}
    try:
        if s.get("active"):
            return max(0.0, float(s.get("hashrate_hps") or 0.0))
    except (TypeError, ValueError):
        pass
    return 0.0


def _pool_total_hps(rec: dict[str, Any]) -> float:
    wm = _worker_map(rec)
    if wm:
        return sum(v[0] for v in wm.values())
    pm = rec.get("pool_miner") or {}
    mn_pool = ((rec.get("miners") or {}).get("pool") or {})
    if not mn_pool.get("active") and pm.get("ok") and pm.get("total_hashrate_hps") is not None:
        try:
            return max(0.0, float(pm["total_hashrate_hps"]))
        except (TypeError, ValueError):
            return 0.0
    return 0.0


def _pool_ledger_last(recs: list[dict[str, Any]]) -> tuple[float | None, float | None]:
    for r in reversed(recs):
        pm = r.get("pool_miner") or {}
        if pm.get("ok") and (pm.get("pending_xsl") is not None or pm.get("paid_xsl") is not None):
            return pm.get("pending_xsl"), pm.get("paid_xsl")
    return None, None


def _scan_records(log_dir: Path, t_min: int, t_max: int) -> tuple[list[tuple[int, dict[str, Any]]], dict[tuple[str, int, int], dict[str, Any]]]:
    key = logcrypt.load_key(log_dir)
    d0 = datetime.fromtimestamp(t_min, tz=timezone.utc).date()
    d1 = datetime.fromtimestamp(t_max, tz=timezone.utc).date()
    by_sec: dict[int, dict[str, Any]] = {}
    coinbases: dict[tuple[str, int, int], dict[str, Any]] = {}

    files = _iter_log_files(log_dir)
    # merge persistent coinbase ledger from all file tails regardless of date window
    # (older blocks' ledger lives in recent files whose tails postdate ledger shipping)
    for p in files:
        try:
            tail = _tail_last_record(p)
            for cb in ((tail or {}).get("solo_coinbases") or []):
                if isinstance(cb, dict) and cb.get("hash") and cb.get("height") is not None and cb.get("timestamp"):
                    k = (str(cb["hash"]), int(cb["height"]), int(cb.get("out_index") or 0))
                    coinbases[k] = cb
        except Exception:
            pass

    for p in files:
        fd = _log_file_date(p)
        if fd is not None and (fd < d0 or fd > d1):
            continue
        try:
            with p.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if "collected_at" not in line or not line.strip():
                        continue
                    try:
                        rec = json.loads(logcrypt.decrypt_line(line.strip(), key))
                        t = int(_parse_ts(str(rec["collected_at"])))
                    except Exception:
                        continue
                    if t < t_min or t > t_max:
                        continue
                    for cb in (rec.get("solo_coinbases") or []):
                        if isinstance(cb, dict) and cb.get("hash") and cb.get("height") is not None and cb.get("timestamp"):
                            kk = (str(cb["hash"]), int(cb["height"]), int(cb.get("out_index") or 0))
                            coinbases[kk] = cb
                    prev = by_sec.get(t)
                    if prev is None or len(rec.get("workers") or []) >= len(prev.get("workers") or []):
                        by_sec[t] = rec
        except OSError:
            continue

    # for movers / ledger tails also allow latest record from later file if t_max covers it
    out = sorted(by_sec.items())
    return out, coinbases


class SkylineCache:
    def __init__(self, log_dir: Path, now_fn=None) -> None:
        self.log_dir = Path(log_dir)
        self._now = now_fn or time.time
        self._lock = threading.Lock()
        self._cache: dict[tuple, tuple[float, dict[str, Any]]] = {}
        self._headers: list[list[int]] | None = None
        self._headers_mtime: float = -1.0
        self._headers_path = Path(log_dir).parent / "net-headers.json"

    def _memo(self, key: tuple, ttl: float, fn):
        now = self._now()
        with self._lock:
            ent = self._cache.get(key)
            if ent and (now - ent[0]) < ttl:
                return ent[1]
        val = fn()
        with self._lock:
            if len(self._cache) > 64:
                self._cache.clear()
            self._cache[key] = (now, val)
        return val

    def get(self, hours: float, buckets: int = 72, latest_rec: dict[str, Any] | None = None, scope: str = "fleet", worker: str | None = None) -> dict[str, Any]:
        scope = scope if scope in ("fleet", "network", "solo", "worker") else "fleet"
        if scope == "network":
            return self._memo(("net", hours, buckets), 30.0, lambda: self._build_network(hours, buckets))
        return self._memo(("sky", hours, buckets, scope, worker), 30.0, lambda: self._build(hours, buckets, latest_rec, scope, worker))

    def _build(self, hours: float, buckets: int, latest_rec: dict[str, Any] | None, scope: str = "fleet", worker: str | None = None) -> dict[str, Any]:
        buckets = max(24, min(120, int(buckets)))
        now_ts = int(self._now())
        span = int(hours * 3600.0) if hours > 0 else 0
        t_min = (now_ts - span - 600) if span > 0 else 0
        rows, cbs = _scan_records(self.log_dir, t_min, now_ts + 120)
        if len(rows) < 2:
            return {"ok": False, "error": "not enough telemetry records for skyline"}
        t_latest = min(now_ts, rows[-1][0])
        t_start = (t_latest - span) if span > 0 else rows[0][0]
        # clip records to requested window (fallback to last rows if sparse)
        rows = [(t, r) for (t, r) in rows if t_start <= t <= t_latest]
        if len(rows) < 2:
            return {"ok": False, "error": "not enough telemetry records inside selected window"}

        dts = [rows[i + 1][0] - rows[i][0] for i in range(len(rows) - 1) if 0 < rows[i + 1][0] - rows[i][0] < 600]
        dts.sort()
        med_dt = dts[len(dts) // 2] if dts else 60.0
        max_dt = max(180.0, med_dt * 3)
        bw = (t_latest - t_start) / float(buckets)

        slots: list[dict[str, Any]] = []
        for i in range(buckets):
            bt0 = int(round(t_start + i * bw))
            bt1 = int(round(t_start + (i + 1) * bw))
            slots.append({"i": i, "t0": bt0, "t1": bt1, "rows": []})
        for t, r in rows:
            bi = min(buckets - 1, max(0, int((t - t_start) / bw)))
            slots[bi]["rows"].append((t, r))

        solo_sum_all = 0.0
        pool_sum_all = 0.0
        hps_all = []
        out_buckets: list[dict[str, Any]] = []
        for s in slots:
            rr = s["rows"]
            n = len(rr)
            if n == 0:
                out_buckets.append({"i": s["i"], "t0": s["t0"], "t1": s["t1"], "n": 0, "empty": True})
                continue
            hs = []
            so = []
            po = []
            for t, r in rr:
                pool_h = _pool_total_hps(r)
                base_d = float(((r.get("derived") or {}).get("total_hashrate_hps")) or _solo_hps(r) or 0.0)
                if scope == "solo":
                    hval = _solo_hps(r)
                    solo_h = hval
                elif scope == "worker":
                    hval = float((_worker_map(r).get(worker or "") or (0.0, "", ""))[0])
                    solo_h = base_d
                else:
                    hval = base_d + pool_h
                    solo_h = base_d
                hs.append(hval)
                so.append(solo_h)
                po.append(pool_h)
            h_open = hs[0]
            h_close = hs[-1]
            h_high = max(hs)
            h_low = min(hs)
            chg = ((h_close - h_open) / h_open * 100.0) if h_open > 0 else 0.0
            hi_off = ((h_high - h_open) / h_open * 100.0) if h_open > 0 else 0.0
            lo_off = ((h_low - h_open) / h_open * 100.0) if h_open > 0 else 0.0
            # work GH approx from consecutive samples inside bucket with dt cap
            work_h = 0.0
            for k in range(1, n):
                dt = float(rr[k][0] - rr[k - 1][0])
                if 0 < dt <= max_dt:
                    work_h += ((hs[k - 1] + hs[k]) / 2.0) * dt
            # scale partial ends using avg hps * remaining bucket time up to n*med_dt
            work_gh = (work_h / 1e9) if work_h > 0 else (sum(hs) / n * min(bw, n * med_dt) / 1e9)
            b_cbs = [
                {"height": cb["height"], "timestamp": cb["timestamp"], "amount_grains": cb["amount_grains"]}
                for cb in cbs.values()
                if s["t0"] <= int(cb["timestamp"]) < s["t1"] or (s["i"] == buckets - 1 and int(cb["timestamp"]) == s["t1"])
            ]
            solo_sum_all += sum(so) / n
            pool_sum_all += sum(po) / n
            hps_all.extend(hs)
            out_buckets.append({
                "i": s["i"], "t0": s["t0"], "t1": s["t1"], "n": n, "empty": False,
                "open": round(h_open, 1), "close": round(h_close, 1),
                "high": round(h_high, 1), "low": round(h_low, 1),
                "chg_pct": round(chg, 3), "hi_pct": round(hi_off, 3), "lo_pct": round(lo_off, 3),
                "avg_hps": round(sum(hs) / n, 1), "solo_avg_hps": round(sum(so) / n, 1),
                "pool_avg_hps": round(sum(po) / n, 1), "work_gh": round(work_gh, 4),
                "solo_blocks": b_cbs,
            })

        non_empty = [b for b in out_buckets if not b["empty"]]
        if non_empty:
            w_avg = sum(b["avg_hps"] for b in non_empty) / len(non_empty)
            peak = max(hps_all)
            low = min(hps_all)
            s_mean = sum(b["solo_avg_hps"] for b in non_empty) / len(non_empty)
            p_mean = sum(b["pool_avg_hps"] for b in non_empty) / len(non_empty)
            s_share = (s_mean / (s_mean + p_mean) * 100.0) if (s_mean + p_mean) > 0 else 0.0
            biggest_rise = max(non_empty, key=lambda b: b["chg_pct"])
            biggest_drop = min(non_empty, key=lambda b: b["chg_pct"])
            max_work = max(b["work_gh"] for b in non_empty) or 1.0
        else:
            w_avg = peak = low = s_share = max_work = 0.0
            biggest_rise = biggest_drop = None

        # latest movers from latest_rec (fallback last row)
        src_rec = latest_rec or rows[-1][1]
        solo_cur = _solo_hps(src_rec)
        movers: list[dict[str, Any]] = []
        if solo_cur > 0 or ((src_rec.get("miners") or {}).get("solo") or {}).get("active"):
            movers.append({"id": "solo", "label": "Solo (own node)", "kind": "solo", "hps": round(solo_cur, 1), "active": solo_cur > 0, "pool": "own node"})
        for wid, (hf, label, plabel) in _worker_map(src_rec).items():
            movers.append({"id": wid, "label": label, "kind": "pool", "hps": round(hf, 1), "active": hf > 0, "pool": plabel})
        # include offline pool workers from pm offline lists with 0 hps so they are visible
        seen_w = {m["id"] for m in movers}
        for w in (src_rec.get("workers") or []):
            if isinstance(w, dict) and w.get("source") == "pool_api" and str(w.get("worker_id")) not in seen_w:
                movers.append({"id": str(w.get("worker_id")), "label": str(w.get("worker_id")), "kind": "pool", "hps": 0.0, "active": False, "pool": str(w.get("rig_id") or "pool").replace("pool/", "")})
        movers.sort(key=lambda m: -float(m["hps"]))

        srcs = [latest_rec] if latest_rec else [r for _, r in rows[-10:]]
        pend_xsl, paid_xsl = _pool_ledger_last(srcs)
        cb_all = sorted([{"height": cb["height"], "timestamp": cb["timestamp"], "amount_grains": cb["amount_grains"]} for cb in cbs.values() if t_start <= int(cb["timestamp"]) <= t_latest], key=lambda d: -d["timestamp"])

        return {
            "ok": True,
            "hours": hours,
            "t_start": t_start,
            "t_end": t_latest,
            "bucket_secs": round(bw, 1),
            "buckets": out_buckets,
            "pulse": {
                "avg_hps": round(w_avg, 1), "peak_hps": round(peak, 1), "low_hps": round(low, 1),
                "solo_share_pct": round(s_share, 2), "pool_share_pct": round(100.0 - s_share, 2),
                "biggest_rise": ({"i": biggest_rise["i"], "t0": biggest_rise["t0"], "chg_pct": biggest_rise["chg_pct"]} if biggest_rise else None),
                "biggest_drop": ({"i": biggest_drop["i"], "t0": biggest_drop["t0"], "chg_pct": biggest_drop["chg_pct"]} if biggest_drop else None),
                "work_gh": round(sum(b["work_gh"] for b in non_empty), 3),
                "max_work_gh": round(max_work, 4),
                "pool_unpaid_xsl": pend_xsl, "pool_paid_xsl": paid_xsl,
                "solo_blocks_total": len(cb_all),
            },
            "movers": movers,
            "solo_blocks": cb_all,
            "computed_at": now_ts,
            "scope": scope,
            "worker": worker or None,
            "network": False,
        }

    def inspect(self, t0: int, t1: int, scope: str = "fleet", worker: str | None = None) -> dict[str, Any]:
        if t0 >= t1 or (t1 - t0) > 400 * 86400 or (t1 - t0) < 10:
            raise ValueError("invalid candle t0/t1 range")
        if scope == "network":
            return self._memo(("insp-net", t0, t1), 60.0, lambda: self._inspect_network(t0, t1))
        return self._memo(("insp", t0, t1), 60.0, lambda: self._inspect(t0, t1))

    def _inspect(self, t0: int, t1: int) -> dict[str, Any]:
        dt = t1 - t0
        prev_t0 = t0 - dt
        rows, cbs = _scan_records(self.log_dir, prev_t0 - 120, t1 + 60)
        cur_rows = [r for t, r in rows if t0 <= t <= t1]
        prev_rows = [r for t, r in rows if prev_t0 <= t < t0]

        def period_stats(rr: list[dict[str, Any]]) -> tuple[dict[str, float], dict[str, tuple[str, str]], float, float]:
            sums: dict[str, float] = {}
            meta: dict[str, tuple[str, str]] = {}
            solo_s = 0.0
            pool_s = 0.0
            for r in rr:
                solo_h = _solo_hps(r)
                pool_w = _worker_map(r)
                pool_h = sum(v[0] for v in pool_w.values()) if pool_w else _pool_total_hps(r)
                solo_s += solo_h
                pool_s += pool_h
                sums["solo"] = sums.get("solo", 0.0) + solo_h
                meta["solo"] = ("Solo (own node)", "own node")
                for wid, (hf, label, plabel) in pool_w.items():
                    sums[wid] = sums.get(wid, 0.0) + hf
                    meta[wid] = (label, plabel)
            n = max(1, len(rr))
            avg = {k: v / n for k, v in sums.items()}
            return avg, meta, solo_s / n, pool_s / n

        cur_avg, cur_meta, solo_cur, pool_cur = period_stats(cur_rows)
        prev_avg, prev_meta, solo_prev, pool_prev = period_stats(prev_rows)
        meta = {**prev_meta, **cur_meta}
        ids = sorted(set(cur_avg) | set(prev_avg), key=lambda k: -cur_avg.get(k, 0.0))
        total_avg = sum(cur_avg.get(k, 0.0) for k in ids)

        contribs = []
        for wid in ids:
            a = cur_avg.get(wid, 0.0)
            pa = prev_avg.get(wid, 0.0)
            label, plabel = meta.get(wid, (wid, "pool"))
            contribs.append({
                "id": wid, "label": label, "pool": plabel,
                "kind": "solo" if wid == "solo" else "pool",
                "avg_hps": round(a, 1), "prev_avg_hps": round(pa, 1),
                "delta_hps": round(a - pa, 1),
                "share_pct": round(a / total_avg * 100.0, 1) if total_avg > 0 else 0.0,
            })

        cb_win = sorted(
            [{"height": cb["height"], "timestamp": cb["timestamp"], "amount_grains": cb["amount_grains"]} for cb in cbs.values() if t0 <= int(cb["timestamp"]) <= t1],
            key=lambda d: d["timestamp"],
        )
        return {
            "ok": True,
            "t0": t0, "t1": t1, "span_secs": dt,
            "samples_cur": len(cur_rows), "samples_prev": len(prev_rows),
            "total_avg_hps": round(total_avg, 1),
            "solo_avg_hps": round(solo_cur, 1), "pool_avg_hps": round(pool_cur, 1),
            "solo_delta_hps": round(solo_cur - solo_prev, 1),
            "pool_delta_hps": round(pool_cur - pool_prev, 1),
            "contributors": contribs,
            "solo_blocks": cb_win,
        }

    # ---------- network headers sidecar & whole-chain skyline ----------
    def ingest_headers(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or payload.get("schema") != "net_headers_v1":
            raise ValueError("expected net_headers_v1 schema")
        items = payload.get("headers")
        if not isinstance(items, list) or len(items) > 5000:
            raise ValueError("headers list missing or too large (max 5000 per push)")
        clean: list[list[int]] = []
        for it in items:
            if not (isinstance(it, (list, tuple)) and len(it) == 3):
                raise ValueError("header rows must be [height, ts, work]")
            h, ts, w = int(it[0]), int(it[1]), int(it[2])
            if h < 0 or ts < 1_000_000_000 or w <= 0:
                raise ValueError("header row values out of range")
            clean.append([h, ts, w])

        with self._lock:
            existing = self._read_headers_disk()
            merged = {int(r[0]): [int(r[1]), int(r[2])] for r in existing}
            for h, ts, w in clean:
                merged[h] = [ts, w]
            if len(merged) > 30000:
                keys = sorted(merged)[-30000:]
                merged = {k: merged[k] for k in keys}
            ordered = [[k, merged[k][0], merged[k][1]] for k in sorted(merged)]
            try:
                self._headers_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self._headers_path.with_name(self._headers_path.name + f".{os.getpid()}.tmp")
                tmp.write_text(json.dumps(ordered, separators=(",", ":")), encoding="utf-8")
                os.replace(tmp, self._headers_path)
                self._headers = ordered
                self._headers_mtime = self._headers_path.stat().st_mtime
            except OSError:
                self._headers = ordered
            self._cache.clear()
            return {
                "ok": True,
                "count": len(ordered),
                "min_height": ordered[0][0] if ordered else None,
                "max_height": ordered[-1][0] if ordered else None,
            }

    def _read_headers_disk(self) -> list[list[int]]:
        try:
            if self._headers_path.is_file():
                d = json.loads(self._headers_path.read_text(encoding="utf-8"))
                if isinstance(d, list):
                    return d
        except Exception:
            pass
        return []

    def _get_headers(self) -> list[list[int]]:
        with self._lock:
            mtime = -1.0
            try:
                mtime = self._headers_path.stat().st_mtime if self._headers_path.is_file() else -1.0
            except OSError:
                pass
            if self._headers is None or (mtime > 0 and mtime != self._headers_mtime):
                self._headers = self._read_headers_disk()
                self._headers_mtime = mtime
            return self._headers or []

    def _tail_coinbases(self) -> list[dict[str, Any]]:
        coinbases: dict[tuple[str, int, int], dict[str, Any]] = {}
        for p in _iter_log_files(self.log_dir):
            try:
                tail = _tail_last_record(p)
                for cb in ((tail or {}).get("solo_coinbases") or []):
                    if isinstance(cb, dict) and cb.get("hash") and cb.get("height") is not None and cb.get("timestamp"):
                        k = (str(cb["hash"]), int(cb["height"]), int(cb.get("out_index") or 0))
                        coinbases[k] = cb
            except Exception:
                pass
        return list(coinbases.values())

    def _build_network(self, hours: float, buckets: int) -> dict[str, Any]:
        H = self._get_headers()
        if len(H) < 15:
            return {"ok": False, "error": "network headers still syncing from node — available after first header sync (~30s)", "headers_cached": len(H)}
        buckets = max(24, min(120, int(buckets)))
        W = 20
        ts_all = [int(r[1]) for r in H]
        work_all = [int(r[2]) for r in H]
        # rolling H/s samples
        roll_t: list[int] = []
        roll_v: list[float] = []
        roll_wsum: list[float] = []
        cum_w = [0.0]
        for w in work_all:
            cum_w.append(cum_w[-1] + w)
        for i in range(W, len(H)):
            dt = ts_all[i] - ts_all[i - W]
            if dt > 0:
                ws = cum_w[i + 1] - cum_w[i - W + 1]
                roll_t.append(ts_all[i])
                roll_v.append(ws / dt)
        if len(roll_t) < 2:
            return {"ok": False, "error": "insufficient header timestamps"}

        t_latest = roll_t[-1]
        t_start = max(roll_t[0], t_latest - int(hours * 3600)) if hours > 0 else roll_t[0]
        bw = max(1.0, (t_latest - t_start) / buckets)
        lo_idx0 = bisect.bisect_left(roll_t, t_start)
        hi_idx0 = bisect.bisect_right(roll_t, t_latest)
        r_win = roll_v[lo_idx0:hi_idx0]

        cbs = self._tail_coinbases()
        slots = []
        for i in range(buckets):
            bt0 = t_start + i * bw
            bt1 = t_start + (i + 1) * bw if i < buckets - 1 else t_latest + 1
            l0 = bisect.bisect_left(roll_t, bt0)
            l1 = bisect.bisect_left(roll_t, bt1)
            vals = roll_v[l0:l1]
            # raw headers for block count & intervals & work
            h0 = bisect.bisect_left(ts_all, bt0)
            h1 = bisect.bisect_left(ts_all, bt1 if i < buckets - 1 else t_latest + 1)
            hb = H[h0:h1]
            blocks_n = len(hb)
            work_gh = sum(int(r[2]) for r in hb) / 1e9
            ivs = [int(hb[j][1]) - int(hb[j - 1][1]) for j in range(1, len(hb)) if int(hb[j][1]) >= int(hb[j - 1][1])]
            if not vals:
                # interpolate rolling sample nearest bucket midpoint so sparse buckets still show continuous line without gaps for network (header series continuous)
                slots.append({"i": i, "t0": int(bt0), "t1": int(round(bt1)), "n": 0, "empty": True, "blocks_n": blocks_n, "work_gh": round(work_gh, 4), "solo_blocks": []})
                continue
            op, cl = vals[0], vals[-1]
            hi, lo = max(vals), min(vals)
            chg = (cl - op) / op * 100.0 if op > 0 else 0.0
            bc = [cb for cb in cbs if bt0 <= int(cb["timestamp"]) < bt1]
            slots.append({
                "i": i, "t0": int(round(bt0)), "t1": int(round(bt1)), "n": len(vals), "empty": False,
                "open": round(op, 1), "close": round(cl, 1), "high": round(hi, 1), "low": round(lo, 1),
                "chg_pct": round(chg, 3),
                "hi_pct": round((hi - op) / op * 100.0, 3) if op > 0 else 0.0,
                "lo_pct": round((lo - op) / op * 100.0, 3) if op > 0 else 0.0,
                "avg_hps": round(sum(vals) / len(vals), 1), "solo_avg_hps": round(sum(vals) / len(vals), 1), "pool_avg_hps": 0.0,
                "work_gh": round(work_gh, 4), "blocks_n": blocks_n,
                "avg_iv_s": round(sum(ivs) / len(ivs), 1) if ivs else None,
                "solo_blocks": bc,
            })

        ne = [b for b in slots if not b["empty"]]
        all_ivs = []
        h_s = bisect.bisect_left(ts_all, t_start)
        h_e = bisect.bisect_right(ts_all, t_latest)
        hw = ts_all[h_s:h_e]
        for j in range(1, len(hw)):
            all_ivs.append(hw[j] - hw[j - 1])
        all_ivs_s = sorted(all_ivs)
        avg_iv = (sum(all_ivs) / len(all_ivs)) if all_ivs else None
        med_iv = all_ivs_s[len(all_ivs_s) // 2] if all_ivs_s else None
        target_s = 300
        r_min = min(r_win) if r_win else 0.0
        r_max = max(r_win) if r_win else 0.0
        w_avg = sum(b["avg_hps"] for b in ne) / len(ne) if ne else 0.0
        br = max(ne, key=lambda b: b["chg_pct"]) if ne else None
        bd = min(ne, key=lambda b: b["chg_pct"]) if ne else None
        max_w = max((b["work_gh"] for b in ne), default=1.0) or 1.0
        tot_w = sum(b["work_gh"] for b in ne)
        sb_win = [cb for cb in cbs if t_start <= int(cb["timestamp"]) <= t_latest]

        return {
            "ok": True, "hours": hours, "scope": "network", "worker": None, "network": True,
            "t_start": int(t_start), "t_end": int(t_latest), "bucket_secs": round(bw, 1),
            "buckets": slots, "headers_cached": len(H),
            "pulse": {
                "avg_hps": round(w_avg, 1), "peak_hps": round(r_max, 1), "low_hps": round(r_min, 1),
                "solo_share_pct": 0.0, "pool_share_pct": 100.0,
                "biggest_rise": ({"i": br["i"], "t0": br["t0"], "chg_pct": br["chg_pct"]} if br else None),
                "biggest_drop": ({"i": bd["i"], "t0": bd["t0"], "chg_pct": bd["chg_pct"]} if bd else None),
                "work_gh": round(tot_w, 2), "max_work_gh": round(max_w, 4),
                "pool_unpaid_xsl": None, "pool_paid_xsl": None,
                "solo_blocks_total": len(sb_win),
                "blocks_in_span": len(all_ivs) + 1 if all_ivs else len(hw),
                "avg_interval_s": round(avg_iv, 1) if avg_iv else None,
                "median_interval_s": med_iv,
                "min_interval_s": min(all_ivs_s) if all_ivs_s else None,
                "max_interval_s": max(all_ivs_s) if all_ivs_s else None,
                "target_s": target_s,
            },
            "movers": [],
            "solo_blocks": sorted([{"height": cb["height"], "timestamp": cb["timestamp"], "amount_grains": cb["amount_grains"]} for cb in sb_win], key=lambda d: -d["timestamp"]),
            "computed_at": int(self._now()),
        }

    def _inspect_network(self, t0: int, t1: int) -> dict[str, Any]:
        H = self._get_headers()
        if not H:
            return {"ok": False, "error": "network headers not cached yet"}
        ts = [int(r[1]) for r in H]
        i0 = max(0, bisect.bisect_left(ts, t0) - 1)
        i1 = min(len(H), bisect.bisect_right(ts, t1))
        sub = H[i0:i1]
        ivs = []
        for j in range(1, len(sub)):
            dt = int(sub[j][1]) - int(sub[j - 1][1])
            ivs.append((int(sub[j][0]), max(0, dt)))
        work_sum = sum(int(r[2]) for r in H[bisect.bisect_left(ts, t0):bisect.bisect_right(ts, t1)])
        dt_list = sorted(v for _, v in ivs if v >= 0)
        avg_iv = sum(dt_list) / len(dt_list) if dt_list else None
        med_iv = dt_list[len(dt_list) // 2] if dt_list else None
        target_s = 300
        fastest = sorted(ivs, key=lambda x: x[1])[:5]
        slowest = sorted(ivs, key=lambda x: -x[1])[:5]
        return {
            "ok": True, "network": True, "t0": t0, "t1": t1, "span_secs": t1 - t0,
            "blocks_in_window": max(0, len(sub) - (1 if len(sub) > 0 and int(sub[0][1]) < t0 else 0)),
            "work_gh": round(work_sum / 1e9, 3),
            "avg_interval_s": round(avg_iv, 1) if avg_iv is not None else None,
            "median_interval_s": med_iv,
            "min_interval_s": min(dt_list) if dt_list else None,
            "max_interval_s": max(dt_list) if dt_list else None,
            "target_s": target_s,
            "vs_target_pct": round((avg_iv - target_s) / target_s * 100.0, 1) if avg_iv is not None else None,
            "fastest": [{"height": h, "iv_s": v} for h, v in fastest],
            "slowest": [{"height": h, "iv_s": v} for h, v in slowest],
        }
