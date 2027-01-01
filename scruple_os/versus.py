"""Solo vs pool mining comparison computed from telemetry logs and on-chain coinbase ledger.

Metrics are measured over a common time span per request so comparisons are apples-to-apples:
- Work (hashes) from trapezoidal integration of active H/s, capping intervals so missing
  collection days never fabricate work or active time.
- Pool (scruple.eu) earned = pool ledger delta (paid_grains + pending_grains) — payout drops
  in pending cancel increases in paid, so delta measures rewards credited in the window.
- Solo earned = verified on-chain coinbase outputs to tracked wallets (`solo_coinbases`
  persistent ledger pushed by collector from node UTXOs + get_block timestamps).
"""

from __future__ import annotations

import json

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import logcrypt
from .storage import _iter_log_files, _log_file_date, _parse_ts, _tail_last_record


def _solo_hps(rec: dict[str, Any]) -> float:
    s = (rec.get("miners") or {}).get("solo") or {}
    try:
        if s.get("active"):
            return float(s.get("hashrate_hps") or 0.0)
    except (TypeError, ValueError):
        pass
    return 0.0


def _pool_group_hps(rec: dict[str, Any], group: str) -> float:
    best: dict[str, float] = {}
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
        rid = str(w.get("rig_id") or "")
        g = "scruple" if ("scruple.eu" in rid or rid in ("pool/scruple-pool", "pool", "scruple-pool")) else "other"
        if g != group:
            continue
        wid = str(w.get("worker_id") or id(w))
        if wid not in best or hf > best[wid]:
            best[wid] = hf
    return sum(best.values())


def _ledger_total_grains(rec: dict[str, Any]) -> int | None:
    pm = rec.get("pool_miner") or {}
    if not isinstance(pm, dict):
        return None
    pg, pend = pm.get("paid_grains"), pm.get("pending_grains")
    if isinstance(pg, (int, float)) or isinstance(pend, (int, float)):
        try:
            return int(pg or 0) + int(pend or 0)
        except (TypeError, ValueError):
            return None
    px, pex = pm.get("paid_xsl"), pm.get("pending_xsl")
    if px is not None or pex is not None:
        try:
            return int(round((float(px or 0) + float(pex or 0)) * 1e8))
        except (TypeError, ValueError):
            return None
    return None


def _pool_fee_bps(rec: dict[str, Any]) -> int:
    pa = rec.get("pool_api") or {}
    v = pa.get("fee_bps")
    if isinstance(v, (int, float)):
        return int(v)
    return 0


def compute_versus(log_dir: Path, hours: float | None, now: float | None = None) -> dict[str, Any]:
    import time as _t

    now_ts = float(now if now is not None else _t.time())
    cutoff_ts = (now_ts - hours * 3600.0) if hours else None
    cutoff_date = datetime.fromtimestamp(cutoff_ts, tz=timezone.utc).date() if cutoff_ts else None

    key = logcrypt.load_key(log_dir)

    by_sec: dict[int, dict[str, Any]] = {}
    coinbases: dict[tuple[str, int, int], dict[str, Any]] = {}

    for p in _iter_log_files(log_dir):
        try:
            if cutoff_date is not None:
                fd = _log_file_date(p)
                if fd is not None and fd < cutoff_date:
                    continue
        except Exception:
            pass
        # merge tail coinbases for persistent cross-window history
        try:
            tail = _tail_last_record(p)
            for cb in ((tail or {}).get("solo_coinbases") or []):
                if isinstance(cb, dict) and cb.get("hash") and cb.get("height") is not None:
                    k = (str(cb["hash"]), int(cb["height"]), int(cb.get("out_index") or 0))
                    coinbases[k] = cb
        except Exception:
            pass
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
                    if t > now_ts + 300:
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

    all_ts = sorted(by_sec)
    if not all_ts:
        return {"ok": False, "error": "no telemetry history available"}

    t_latest = all_ts[-1]
    span_end = t_latest
    req_start = max(all_ts[0], int(now_ts - hours * 3600.0)) if hours else all_ts[0]
    in_ts = [t for t in all_ts if req_start <= t <= span_end]
    if len(in_ts) < 2:
        in_ts = all_ts[-2:] if len(all_ts) >= 2 else all_ts
    t_first, t_last = in_ts[0], in_ts[-1]
    span_secs = max(1, t_last - t_first)

    dts = [in_ts[i + 1] - in_ts[i] for i in range(len(in_ts) - 1) if 0 < in_ts[i + 1] - in_ts[i] < 600]
    dts.sort()
    med_dt = dts[len(dts) // 2] if dts else 60.0
    max_dt = max(240.0, med_dt * 3)

    solo_work = 0.0
    solo_active = 0.0
    p_scr_work = 0.0
    p_scr_active = 0.0
    p_oth_work = 0.0
    p_oth_active = 0.0

    for i in range(1, len(in_ts)):
        t0, t1 = in_ts[i - 1], in_ts[i]
        dt = float(t1 - t0)
        if dt <= 0 or dt > max_dt:
            continue
        r0, r1 = by_sec[t0], by_sec[t1]
        s0, s1 = _solo_hps(r0), _solo_hps(r1)
        sm = (s0 + s1) / 2.0
        solo_work += sm * dt
        if sm > 0:
            solo_active += dt

        a0, a1 = _pool_group_hps(r0, "scruple"), _pool_group_hps(r1, "scruple")
        am = (a0 + a1) / 2.0
        p_scr_work += am * dt
        if am > 0:
            p_scr_active += dt

        b0, b1 = _pool_group_hps(r0, "other"), _pool_group_hps(r1, "other")
        bm = (b0 + b1) / 2.0
        p_oth_work += bm * dt
        if bm > 0:
            p_oth_active += dt

    led = [(t, _ledger_total_grains(by_sec[t])) for t in in_ts]
    led = [(t, v) for t, v in led if v is not None]
    pool_earned_grains: int | None = None
    if len(led) >= 2:
        pool_earned_grains = max(0, led[-1][1] - led[0][1])

    last_rec = by_sec[t_last]
    pm_last = last_rec.get("pool_miner") or {}
    fee_bps = _pool_fee_bps(last_rec)
    node = last_rec.get("node") or {}
    pool_api = last_rec.get("pool_api") or {}
    diff_hashes = node.get("network_difficulty_hashes") or pool_api.get("network_difficulty_hashes")
    try:
        diff_hashes = float(diff_hashes) if diff_hashes else 0.0
    except (TypeError, ValueError):
        diff_hashes = 0.0
    reward_grains = node.get("block_reward_grains") or pool_api.get("block_reward_grains") or 100_000_000
    reward_xsl = float(reward_grains) / 1e8

    cb_win = [
        cb for cb in coinbases.values()
        if t_first <= int(cb["timestamp"]) <= span_end
    ]
    cb_win.sort(key=lambda d: int(d["timestamp"]))
    solo_earned_grains = sum(int(cb["amount_grains"]) for cb in cb_win)
    solo_blocks = len(cb_win)

    solo_earned_xsl = solo_earned_grains / 1e8
    pool_earned_xsl = (pool_earned_grains or 0) / 1e8 if pool_earned_grains is not None else None

    solo_gh = solo_work / 1e9
    pool_gh = p_scr_work / 1e9

    expected_solo_xsl = (solo_work / diff_hashes) * reward_xsl if diff_hashes > 0 else None
    expected_pool_xsl = ((p_scr_work / diff_hashes) * reward_xsl * (1 - fee_bps / 10000.0)) if diff_hashes > 0 else None

    def luck(act: float | None, exp: float | None) -> float | None:
        if act is None or exp is None or exp <= 0:
            return None
        return act / exp * 100.0

    def day_rate_active(earned: float | None, active_s: float) -> float | None:
        if earned is None or active_s <= 0:
            return None
        return earned * 86400.0 / active_s

    def avg_act(w: float, act_s: float) -> float | None:
        return (w / act_s) if act_s > 0 else None

    solo_xpg = (solo_earned_xsl / solo_gh) if solo_gh > 0 else None
    pool_xpg = (pool_earned_xsl / pool_gh) if (pool_earned_xsl is not None and pool_gh > 0) else None

    raw_winner = "unknown"
    if pool_earned_xsl is not None:
        if solo_earned_xsl > pool_earned_xsl + 1e-9:
            raw_winner = "solo"
        elif pool_earned_xsl > solo_earned_xsl + 1e-9:
            raw_winner = "pool"
        else:
            raw_winner = "tie"

    eff_winner = "unknown"
    if solo_xpg is not None and pool_xpg is not None:
        if solo_xpg > pool_xpg * 1.001:
            eff_winner = "solo"
        elif pool_xpg > solo_xpg * 1.001:
            eff_winner = "pool"
        else:
            eff_winner = "tie"

    if pool_earned_xsl is None:
        headline = f"Solo earned {solo_earned_xsl:.4f} XSL ({solo_blocks} block{'s' if solo_blocks != 1 else ''}) on-chain; pool ledger delta unavailable."
    else:
        if raw_winner == "solo":
            headline = f"Solo is ahead on raw XSL ({solo_earned_xsl:.4f} vs {pool_earned_xsl:.4f} XSL) over the measured {span_secs / 3600:.1f}h."
        elif raw_winner == "pool":
            headline = f"Pool is ahead on raw XSL ({pool_earned_xsl:.4f} vs {solo_earned_xsl:.4f} XSL) over the measured {span_secs / 3600:.1f}h."
        else:
            headline = f"Solo and pool are tied on raw XSL ({solo_earned_xsl:.4f} XSL) over the measured span."

    s_luck = luck(solo_earned_xsl, expected_solo_xsl)
    note_parts: list[str] = []
    if expected_solo_xsl is not None and s_luck is not None:
        note_parts.append(
            f"Solo earned from {solo_blocks} on-chain block{'s' if solo_blocks != 1 else ''}; work done implies ~{expected_solo_xsl:.2f} XSL expected at current difficulty (payout luck {s_luck:.0f}%)."
        )
    if solo_xpg is not None and pool_xpg is not None:
        eff_txt = "Solo" if eff_winner == "solo" else ("Pool" if eff_winner == "pool" else "Neither side")
        note_parts.append(f"Per GH of work: {eff_txt} leads ({solo_xpg:.2f} vs {pool_xpg:.2f} XSL/GH).")
    note_parts.append(f"Pool figures are scruple.eu pool ledger net of {fee_bps / 100:.2f}% fee.")

    return {
        "ok": True,
        "span_start": t_first,
        "span_end": span_end,
        "span_secs": span_secs,
        "samples": len(in_ts),
        "difficulty_hashes": diff_hashes or None,
        "solo": {
            "work_gh": round(solo_gh, 4),
            "active_secs": int(round(solo_active)),
            "active_share_pct": round(solo_active / span_secs * 100.0, 1),
            "avg_active_hps": round(avg_act(solo_work, solo_active) or 0.0, 1),
            "earned_grains": solo_earned_grains,
            "earned_xsl": round(solo_earned_xsl, 8),
            "blocks_found": solo_blocks,
            "day_rate_active_xsl": round(day_rate_active(solo_earned_xsl, solo_active) or 0.0, 6),
            "xsl_per_gh": round(solo_xpg, 6) if solo_xpg is not None else None,
            "expected_xsl": round(expected_solo_xsl, 5) if expected_solo_xsl is not None else None,
            "luck_pct": round(s_luck, 1) if s_luck is not None else None,
        },
        "pool": {
            "work_gh": round(pool_gh, 4),
            "active_secs": int(round(p_scr_active)),
            "active_share_pct": round(p_scr_active / span_secs * 100.0, 1),
            "avg_active_hps": round(avg_act(p_scr_work, p_scr_active) or 0.0, 1),
            "earned_grains": pool_earned_grains,
            "earned_xsl": round(pool_earned_xsl, 8) if pool_earned_xsl is not None else None,
            "day_rate_active_xsl": round(day_rate_active(pool_earned_xsl, p_scr_active), 6) if pool_earned_xsl is not None and p_scr_active > 0 else None,
            "xsl_per_gh": round(pool_xpg, 6) if pool_xpg is not None else None,
            "expected_xsl": round(expected_pool_xsl, 5) if expected_pool_xsl is not None else None,
            "luck_pct": round(luck(pool_earned_xsl, expected_pool_xsl), 1) if luck(pool_earned_xsl, expected_pool_xsl) is not None else None,
            "lifetime_paid_xsl": pm_last.get("paid_xsl"),
            "lifetime_pending_xsl": pm_last.get("pending_xsl"),
            "fee_bps": fee_bps,
        },
        "other_pool": {
            "work_gh": round(p_oth_work / 1e9, 4),
            "active_secs": int(round(p_oth_active)),
            "avg_active_hps": round(avg_act(p_oth_work, p_oth_active) or 0.0, 1),
            "note": "Other pools (e.g. fiatjaf): hashrate work measured; pool API reports 0 paid/pending fields so excluded from pool efficiency.",
        },
        "solo_coinbases_count_total": len(coinbases),
        "solo_blocks_in_window": [
            {"height": cb["height"], "timestamp": cb["timestamp"], "amount_grains": cb["amount_grains"]} for cb in cb_win
        ],
        "verdict": {
            "raw_winner": raw_winner,
            "eff_winner": eff_winner,
            "headline": headline,
            "note": " ".join(note_parts),
        },
        "computed_at": now_ts,
    }

