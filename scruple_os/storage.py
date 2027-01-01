"""Multi-rig JSONL telemetry storage reader and fleet aggregator for ScrupleOS."""

from __future__ import annotations

import copy
import json
import os
import math
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import logcrypt
from .collector import validate_rig_id
from .crypto import is_valid_scruple_address, mask_address, schnorr_backend


def prune_old_logs(log_dir: Path, retention_days: int = 30, now: float | None = None) -> int:
    """Delete daily JSONL files older than retention_days (by filename date). 0 disables."""
    if retention_days is None or int(retention_days) <= 0:
        return 0
    current = time.time() if now is None else now
    cutoff_date = datetime.fromtimestamp(current, tz=timezone.utc).date() - timedelta(days=int(retention_days))
    removed = 0
    for path in _iter_log_files(log_dir):
        fdate = _log_file_date(path)
        if fdate is None or fdate >= cutoff_date:
            continue
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass
    return removed


def _log_file_date(path: Path) -> "date | None":
    """Parse the YYYYMMDD date from a `<rig>-YYYYMMDD.jsonl` log filename."""
    try:
        part = path.stem.rsplit("-", 1)[1]
        return datetime.strptime(part, "%Y%m%d").date()
    except Exception:
        return None


def _tail_last_record(path: Path, max_bytes: int = 262144) -> dict[str, Any] | None:
    """Read the newest complete JSON record from the tail of a log file
    (append-only files: the last line is the latest record)."""
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read()
    except OSError:
        return None
    key = logcrypt.load_key(path.parent)
    for raw in reversed(data.splitlines()):
        line = raw.strip()
        if not line:
            continue
        try:
            text = logcrypt.decrypt_line(line.decode("utf-8", "replace"), key)
            rec = json.loads(text)
        except Exception:
            continue
        if isinstance(rec, dict) and "collected_at" in rec:
            return rec
    return None


def _iter_log_files(log_dir: Path) -> list[Path]:
    if not log_dir.exists() or not log_dir.is_dir():
        return []
    return sorted(
        p for p in log_dir.glob("*-*.jsonl") if p.is_file() and p.name.endswith(".jsonl")
    )


def _parse_ts(collected_at: str) -> float:
    ts = datetime.strptime(collected_at, "%Y-%m-%dT%H:%M:%SZ")
    return ts.replace(tzinfo=timezone.utc).timestamp()


def _record_rig_id(rec: dict[str, Any]) -> str:
    raw = str(rec.get("rig_id") or rec.get("host") or "default").strip()
    try:
        return validate_rig_id(raw)
    except ValueError:
        return "default"


def _synthesize_workers(rec: dict[str, Any], rid: str) -> list[dict[str, Any]]:
    existing = rec.get("workers")
    if isinstance(existing, list) and existing:
        return existing
    mn = rec.get("miners") or {}
    if not isinstance(mn, dict):
        return []
    workers: list[dict[str, Any]] = []
    solo = mn.get("solo") or {}
    if isinstance(solo, dict) and (solo.get("active") or solo.get("enabled")):
        workers.append(
            {
                "worker_id": f"{rid}/solo",
                "mode": "solo",
                "active": bool(solo.get("active")),
                "enabled": bool(solo.get("enabled", solo.get("active"))),
                "hashrate_hps": solo.get("hashrate_hps"),
                "threads": solo.get("threads"),
                "accepted": None,
                "rejected": None,
                "blocks_found": solo.get("blocks_found"),
                "total_hashes": solo.get("total_hashes"),
                "pending_grains": None,
                "pending_xsl": None,
                "template_source": "own-node",
                "transport": "local-rpc",
                "uptime_secs": solo.get("uptime_secs"),
            }
        )
    pool = mn.get("pool") or {}
    if isinstance(pool, dict) and (pool.get("active") or pool.get("enabled")):
        workers.append(
            {
                "worker_id": f"{rid}/pool",
                "mode": "pool",
                "active": bool(pool.get("active")),
                "enabled": bool(pool.get("enabled", pool.get("active"))),
                "hashrate_hps": pool.get("hashrate_hps"),
                "threads": pool.get("threads"),
                "accepted": pool.get("accepted"),
                "rejected": pool.get("rejected"),
                "blocks_found": pool.get("blocks"),
                "total_hashes": None,
                "pending_grains": pool.get("pending_grains"),
                "pending_xsl": pool.get("pending_xsl"),
                "template_source": "pool-assigned",
                "transport": pool.get("transport") or "unknown",
                "uptime_secs": pool.get("uptime_secs"),
            }
        )
    return workers


def _normalize_record(rec: dict[str, Any], rid: str) -> dict[str, Any]:
    out = copy.deepcopy(rec)
    out["rig_id"] = rid
    out["workers"] = _synthesize_workers(out, rid)
    if not isinstance(out.get("node_posture"), dict):
        out["node_posture"] = {"outbound_only": None, "rpc_loopback": None}
    return out


def scrub_record_for_vps(
    record: dict[str, Any],
    rig_id: str | None = None,
    mask_addresses: bool = True,
    strip_network: bool = True,
) -> dict[str, Any]:
    """Scrub internal hostnames, LAN IPs, endpoints, exec args, and optional addresses."""
    out = copy.deepcopy(record)
    clean_id = validate_rig_id(rig_id) if rig_id else _record_rig_id(out)
    out["rig_id"] = clean_id

    if strip_network:
        out["host"] = clean_id
        out.pop("lan_ip", None)
        out.pop("node_rpc_endpoint", None)
        out.pop("recent_logs", None)

    for wk in out.get("workers") or []:
        if isinstance(wk, dict):
            wk.pop("exec_args", None)
    mn = out.get("miners")
    if isinstance(mn, dict):
        for role in ("solo", "pool"):
            if isinstance(mn.get(role), dict):
                mn[role].pop("exec_args", None)

    if mask_addresses:
        payout = out.get("payout_address")
        if isinstance(payout, str) and is_valid_scruple_address(payout):
            out["payout_address"] = mask_address(payout)
        wo = out.get("watch_only")
        if isinstance(wo, dict):
            wo["masked"] = True
            wo.pop("per_address", None)
            wo.pop("coinbase_utxos", None)
            addrs = wo.get("addresses")
            if isinstance(addrs, list):
                masked_list = [
                    mask_address(str(a)) if is_valid_scruple_address(str(a)) else str(a)
                    for a in addrs
                ]
                wo["addresses"] = masked_list
                if masked_list:
                    wo["masked_address"] = (
                        masked_list[0]
                        if len(masked_list) == 1
                        else f"{masked_list[0]} (+{len(masked_list) - 1})"
                    )
            ma = wo.get("masked_address")
            if isinstance(ma, str) and is_valid_scruple_address(ma):
                wo["masked_address"] = mask_address(ma)
        pm = out.get("pool_miner")
        if isinstance(pm, dict):
            pm.pop("address", None)

    return out


def _attach_freshness(
    rec: dict[str, Any], stale_after_secs: int, now: float
) -> dict[str, Any]:
    try:
        age = max(0.0, now - _parse_ts(str(rec["collected_at"])))
    except Exception:
        age = float(stale_after_secs + 1)
    out = dict(rec)
    out["rig_id"] = _record_rig_id(out)
    out["fresh"] = {
        "stale": age > stale_after_secs,
        "age_secs": round(age, 1),
    }
    return out


def parse_hours_param(
    raw: str | None, default: float = 6.0, max_hours: float = 720.0
) -> float:
    """Parse and bound the `hours` query parameter; reject NaN, inf, <=0, >max."""
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError("hours must be a finite number") from exc
    if not math.isfinite(val) or val <= 0 or val > max_hours:
        raise ValueError(f"hours must be within (0, {max_hours}]")
    return val


def _daily_usage_by_rig(
    log_dir: Path, now: float | None = None, max_gap_secs: float = 900.0
) -> dict[str, dict[str, Any]]:
    """Compute today's active mining hours and electricity usage (kWh) per rig."""
    current_ts = time.time() if now is None else now
    day_prefix = datetime.fromtimestamp(current_ts, tz=timezone.utc).strftime("%Y-%m-%d")
    key = logcrypt.load_key(log_dir)
    series: dict[str, list[tuple[float, bool, float | None]]] = {}

    today_utc = datetime.fromtimestamp(current_ts, tz=timezone.utc).date()
    for path in _iter_log_files(log_dir):
        fdate = _log_file_date(path)
        if fdate is not None and fdate != today_utc:
            continue
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(logcrypt.decrypt_line(stripped, key))
                        ca = str(rec.get("collected_at") or "")
                        if not ca.startswith(day_prefix):
                            continue
                        ts = _parse_ts(ca)
                    except Exception:
                        continue
                    rid = _record_rig_id(rec)
                    mining = bool((rec.get("derived") or {}).get("mining_active"))
                    raw_watts = (rec.get("power") or {}).get("watts")
                    watts: float | None = None
                    if raw_watts is not None:
                        try:
                            watts = float(raw_watts)
                        except (TypeError, ValueError):
                            watts = None
                    series.setdefault(rid, []).append((ts, mining, watts))
        except OSError:
            continue

    result: dict[str, dict[str, Any]] = {}
    for rid, rows in series.items():
        rows.sort(key=lambda item: item[0])
        fallback_watts: float | None = None
        for _t, _act, w in reversed(rows):
            if w is not None and w > 0:
                fallback_watts = w
                break
        active_secs = 0.0
        kwh = 0.0
        has_watts = False
        for (t0, act0, w0), (t1, _act1, _w1) in zip(rows, rows[1:]):
            dt_s = max(0.0, min(t1 - t0, max_gap_secs))
            if act0:
                active_secs += dt_s
                eff_w = w0 if (w0 is not None and w0 > 0) else fallback_watts
                if eff_w is not None and eff_w > 0:
                    kwh += (eff_w * (dt_s / 3600.0)) / 1000.0
                    has_watts = True
        result[rid] = {
            "hours_mined_today": round(active_secs / 3600.0, 2),
            "kwh_today": round(kwh, 4) if has_watts else None,
            "samples_today": len(rows),
        }
    return result


def _worker_history_stats(
    log_dir: Path,
    now: float,
    lookback_secs: float = 86400.0,
    max_gap_secs: float = 900.0,
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, Any] | None, float | None]:
    """Scan recent logs for per-worker active hours today, last-seen age, and cached pool_miner."""
    cutoff = now - lookback_secs
    day_prefix = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d")
    stats: dict[tuple[str, str], dict[str, Any]] = {}
    best_pm: dict[str, Any] | None = None
    best_pm_ts: float | None = None

    cutoff_date = datetime.fromtimestamp(cutoff, tz=timezone.utc).date()
    key = logcrypt.load_key(log_dir)
    for path in _iter_log_files(log_dir):
        fdate = _log_file_date(path)
        if fdate is not None and fdate < cutoff_date:
            continue
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(logcrypt.decrypt_line(stripped, key))
                        ca = str(rec.get("collected_at") or "")
                        ts = _parse_ts(ca)
                    except Exception:
                        continue
                    if ts < cutoff or ts > now + 60.0:
                        continue
                    rid = _record_rig_id(rec)
                    pm = rec.get("pool_miner")
                    if isinstance(pm, dict) and pm.get("ok") and (now - ts) <= 3600.0:
                        if best_pm_ts is None or ts >= best_pm_ts:
                            best_pm = pm
                            best_pm_ts = ts
                    for wk in _synthesize_workers(rec, rid):
                        if not isinstance(wk, dict):
                            continue
                        w_rig = str(wk.get("rig_id") or rid)
                        w_id = str(wk.get("worker_id") or "").strip()
                        if not w_id:
                            continue
                        key = (w_rig, w_id)
                        entry = stats.setdefault(
                            key,
                            {"last_active_ts": None, "last_snapshot": None, "today_samples": []},
                        )
                        is_act = bool(wk.get("active"))
                        if ca.startswith(day_prefix):
                            entry["today_samples"].append((ts, is_act))
                        if is_act and (
                            entry["last_active_ts"] is None or ts >= entry["last_active_ts"]
                        ):
                            entry["last_active_ts"] = ts
                            entry["last_snapshot"] = dict(wk)
        except OSError:
            continue

    for entry in stats.values():
        samples = sorted(entry["today_samples"], key=lambda item: item[0])
        active_secs = 0.0
        for (t0, act0), (t1, _act1) in zip(samples, samples[1:]):
            dt_s = max(0.0, min(t1 - t0, max_gap_secs))
            if act0:
                active_secs += dt_s
        entry["hours_today"] = round(active_secs / 3600.0, 2) if samples else None

    return stats, best_pm, best_pm_ts


def _latest_by_rig(
    log_dir: Path,
    stale_after_secs: int = 300,
    now: float | None = None,
    vps_scrub: bool = False,
    mask_addresses: bool = False,
) -> dict[str, dict[str, Any]]:
    current_ts = time.time() if now is None else now
    latest: dict[str, tuple[float, dict[str, Any]]] = {}
    for path in _iter_log_files(log_dir):
        rec = _tail_last_record(path)
        if rec is None:
            continue
        try:
            ts = _parse_ts(str(rec["collected_at"]))
        except Exception:
            continue
        rid = _record_rig_id(rec)
        prev = latest.get(rid)
        if prev is None or ts >= prev[0]:
            latest[rid] = (ts, rec)

    usage_map = _daily_usage_by_rig(log_dir, now=current_ts)
    out: dict[str, dict[str, Any]] = {}
    for rid, (_ts, raw_rec) in sorted(latest.items()):
        rec = _normalize_record(raw_rec, rid)
        if vps_scrub or mask_addresses:
            rec = scrub_record_for_vps(
                rec,
                rig_id=rid,
                mask_addresses=mask_addresses or vps_scrub,
                strip_network=vps_scrub,
            )
        if rid in usage_map:
            rec["daily_usage"] = usage_map[rid]
        out[rid] = _attach_freshness(rec, stale_after_secs, current_ts)
    return out


def latest_record(
    log_dir: Path,
    stale_after_secs: int = 300,
    now: float | None = None,
    vps_scrub: bool = False,
    mask_addresses: bool = False,
) -> dict[str, Any] | None:
    """Return newest telemetry record across all rigs (never exposes file paths)."""
    by_rig = _latest_by_rig(
        log_dir,
        stale_after_secs=stale_after_secs,
        now=now,
        vps_scrub=vps_scrub,
        mask_addresses=mask_addresses,
    )
    if not by_rig:
        return None
    return max(by_rig.values(), key=lambda r: _parse_ts(str(r["collected_at"])))


def rig_latest(
    log_dir: Path,
    rig_id: str,
    stale_after_secs: int = 300,
    now: float | None = None,
    vps_scrub: bool = False,
    mask_addresses: bool = False,
) -> dict[str, Any] | None:
    """Return latest telemetry record for a validated rig_id."""
    clean_id = validate_rig_id(rig_id)
    by_rig = _latest_by_rig(
        log_dir,
        stale_after_secs=stale_after_secs,
        now=now,
        vps_scrub=vps_scrub,
        mask_addresses=mask_addresses,
    )
    return by_rig.get(clean_id)


_WORKER_STATUS_RANK = {"active": 4, "api-stale": 3, "idle": 2, "stale": 1, "offline": 0}


def _worker_status_rank(w: dict[str, Any]) -> tuple:
    st = str(w.get("status") or ("active" if w.get("active") else "offline")).strip().lower()
    return (
        _WORKER_STATUS_RANK.get(st, 0),
        1 if w.get("active") else 0,
        str(w.get("last_seen") or ""),
        float(w.get("hashrate_hps") or 0.0),
    )


def _dedupe_workers(workers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate worker rows with the same worker_id (case-insensitive).

    A worker that moves pool can leave an 'offline' ghost under the old pool rig
    (pool_miner offline list) while the same worker_id is active under the new pool;
    or a reconnect can leave an offline row beside an active one in the same record.
    Keep the most-alive row (status rank, active flag, last_seen, hashrate)."""
    order: list[tuple[str | None, dict[str, Any] | None]] = []
    best: dict[str, dict[str, Any]] = {}
    for w in workers:
        if not isinstance(w, dict):
            continue
        key = str(w.get("worker_id") or "").strip().lower()
        if not key:
            order.append((None, w))
            continue
        if key not in best:
            best[key] = w
            order.append((key, None))
        elif _worker_status_rank(w) > _worker_status_rank(best[key]):
            best[key] = w
    out: list[dict[str, Any]] = []
    for key, w in order:
        out.append(w if key is None else best[key])
    return out


def fleet_snapshot(
    log_dir: Path,
    stale_after_secs: int = 300,
    now: float | None = None,
    vps_scrub: bool = False,
    mask_addresses: bool = False,
) -> dict[str, Any]:
    """Aggregate multi-rig fleet telemetry and worker rows."""
    current_ts = time.time() if now is None else now
    by_rig = _latest_by_rig(
        log_dir,
        stale_after_secs=stale_after_secs,
        now=current_ts,
        vps_scrub=vps_scrub,
        mask_addresses=mask_addresses,
    )
    w_stats, last_ok_pm, last_ok_pm_ts = _worker_history_stats(log_dir, current_ts)

    total_hps = 0.0
    active_rigs = 0
    blocks_total = 0
    any_stale = False
    any_regression = False
    sec_warnings: list[str] = []
    workers: list[dict[str, Any]] = []
    current_keys: set[tuple[str, str]] = set()
    offline_workers: list[dict[str, Any]] = []
    pool_miner_best: dict[str, Any] = {"ok": False}
    pool_miner_ts = -1.0
    pool_miner_failed = False
    rigs_out: list[dict[str, Any]] = []
    fleet_hours = 0.0
    fleet_kwh = 0.0
    has_fleet_kwh = False

    for rid, rec in by_rig.items():
        der = rec.get("derived") or {}
        hh = rec.get("host_health") or {}
        fr = rec.get("fresh") or {}
        pwr = rec.get("power") or {}
        daily = rec.get("daily_usage") or {}
        stale = bool(fr.get("stale"))
        regr = bool(hh.get("config_regression"))
        mining = bool(der.get("mining_active"))
        hps = der.get("total_hashrate_hps") or 0.0
        if mining and not stale:
            active_rigs += 1
            if rec.get("collector_transport") != "pool-only":
                total_hps += float(hps)
        blocks_total += int(der.get("blocks_found_total") or 0)
        any_stale = any_stale or stale
        any_regression = any_regression or regr
        fleet_hours += float(daily.get("hours_mined_today") or 0.0)
        if daily.get("kwh_today") is not None:
            fleet_kwh += float(daily["kwh_today"])
            has_fleet_kwh = True
        for w in rec.get("security_warnings") or []:
            tag = f"{rid}:{w}"
            if tag not in sec_warnings:
                sec_warnings.append(tag)
        for wk in rec.get("workers") or []:
            if not isinstance(wk, dict):
                continue
            w_rig = str(wk.get("rig_id") or rid) if wk.get("source") == "pool_api" else rid
            w_id = str(wk.get("worker_id") or "")
            key = (w_rig, w_id)
            if wk.get("source") == "pool_api":
                if key in current_keys:
                    continue
                if wk.get("active") and not stale and wk.get("hashrate_hps") is not None:
                    total_hps += float(wk["hashrate_hps"])
            current_keys.add(key)
            st_info = w_stats.get(key) or {}
            row = {
                "rig_id": w_rig,
                **wk,
                "hours_today": st_info.get("hours_today"),
                "status": "active" if wk.get("active") else "idle",
            }
            workers.append(row)
        pm = rec.get("pool_miner")
        if isinstance(pm, dict) and pm.get("ok"):
            try:
                rec_ts = _parse_ts(str(rec["collected_at"]))
            except Exception:
                rec_ts = 0.0
            if rec_ts >= pool_miner_ts:
                pool_miner_ts = rec_ts
                pool_miner_best = pm
        elif isinstance(pm, dict) and pm.get("ok") is False:
            pool_miner_failed = True
        rigs_out.append(
            {
                "rig_id": rid,
                "host": rec.get("host"),
                "collected_at": rec.get("collected_at"),
                "fresh": fr,
                "mode": (rec.get("miners") or {}).get("mode"),
                "mining_active": mining,
                "total_hashrate_hps": der.get("total_hashrate_hps"),
                "temp_c": hh.get("temp_c", hh.get("tctl_c")),
                "power_watts": pwr.get("watts"),
                "hashes_per_watt": der.get("hashes_per_watt"),
                "config_regression": regr,
                "node_height": (rec.get("node") or {}).get("height"),
                "security_warnings": rec.get("security_warnings") or [],
                "daily_usage": daily,
            }
        )

    if (
        not pool_miner_best.get("ok")
        and last_ok_pm is not None
        and last_ok_pm_ts is not None
        and (current_ts - last_ok_pm_ts) <= 600.0
    ):
        pool_miner_best = {**last_ok_pm, "stale": True}

    current_pool_ids = {
        wk.get("worker_id")
        for wk in workers
        if wk.get("source") == "pool_api" and wk.get("worker_id")
    }
    seen_offline_keys: set[tuple[str, str]] = set()
    for (w_rig, w_id), entry in sorted(w_stats.items()):
        if (w_rig, w_id) in current_keys:
            continue
        last_ts = entry.get("last_active_ts")
        snap = entry.get("last_snapshot")
        if last_ts is None or not isinstance(snap, dict):
            continue
        if snap.get("source") == "pool_api" and w_id in current_pool_ids:
            continue
        w_status = (
            "api-stale"
            if (snap.get("source") == "pool_api" and pool_miner_failed)
            else "offline"
        )
        last_seen_secs = round(max(0.0, current_ts - float(last_ts)), 1)
        workers.append(
            {
                "rig_id": w_rig,
                "worker_id": w_id,
                "mode": snap.get("mode"),
                "active": False,
                "enabled": snap.get("enabled", True),
                "hashrate_hps": 0.0,
                "threads": snap.get("threads"),
                "accepted": snap.get("accepted"),
                "rejected": snap.get("rejected"),
                "blocks_found": snap.get("blocks_found"),
                "total_hashes": snap.get("total_hashes"),
                "pending_grains": snap.get("pending_grains"),
                "pending_xsl": snap.get("pending_xsl"),
                "template_source": snap.get("template_source"),
                "transport": snap.get("transport"),
                "uptime_secs": None,
                "last_seen_secs": last_seen_secs,
                "hours_today": entry.get("hours_today"),
                "schedule": snap.get("schedule"),
                "status": w_status,
                "source": snap.get("source"),
            }
        )
        seen_offline_keys.add((w_rig, w_id))
        offline_workers.append(
            {
                "worker_id": w_id,
                "rig_id": w_rig,
                "status": w_status,
                "last_seen_secs": last_seen_secs,
            }
        )

    if pool_miner_best.get("ok"):
        pm_rig = f"pool/{pool_miner_best.get('pool_name') or 'scruple-pool'}"
        current_pool_ids_lower = {str(x).strip().lower() for x in current_pool_ids if x}
        for ow in pool_miner_best.get("offline_workers") or []:
            ow_id = str(ow.get("worker_name") or "").strip()
            key = (pm_rig, ow_id)
            if not ow_id or key in current_keys or key in seen_offline_keys:
                continue
            # same worker_id active on another pool / record -> not an offline ghost
            if ow_id.lower() in current_pool_ids_lower:
                continue
            seen_offline_keys.add(key)
            ls_secs = ow.get("last_seen_secs")
            workers.append(
                {
                    "rig_id": pm_rig,
                    "worker_id": ow_id,
                    "mode": "pool",
                    "active": False,
                    "enabled": True,
                    "hashrate_hps": 0.0,
                    "threads": None,
                    "accepted": ow.get("accepted"),
                    "rejected": ow.get("rejected"),
                    "blocks_found": 0,
                    "total_hashes": None,
                    "pending_grains": pool_miner_best.get("pending_grains"),
                    "pending_xsl": pool_miner_best.get("pending_xsl"),
                    "template_source": "pool-assigned",
                    "transport": "pool-api",
                    "uptime_secs": None,
                    "last_seen_secs": ls_secs,
                    "hours_today": (w_stats.get(key) or {}).get("hours_today"),
                    "schedule": "24/7",
                    "status": "offline",
                    "source": "pool_api",
                }
            )
            offline_workers.append(
                {
                    "worker_id": ow_id,
                    "rig_id": pm_rig,
                    "status": "offline",
                    "last_seen_secs": ls_secs,
                }
            )

    workers = _dedupe_workers(workers)

    return {
        "ok": True,
        "total_rigs": len(rigs_out),
        "active_rigs": active_rigs,
        "total_hashrate_hps": round(total_hps, 2),
        "active_workers": sum(1 for w in workers if w.get("active")),
        "offline_workers": offline_workers,
        "blocks_found_total": blocks_total,
        "any_stale": any_stale,
        "any_regression": any_regression,
        "security_warnings": sec_warnings,
        "daily_usage": {
            "hours_mined_today": round(fleet_hours, 2),
            "kwh_today": round(fleet_kwh, 4) if has_fleet_kwh else None,
        },
        "watch_only": wallet_summary(
            log_dir,
            stale_after_secs=stale_after_secs,
            now=current_ts,
            vps_scrub=vps_scrub,
            mask_addresses=mask_addresses,
        ),
        "pool_miner": pool_miner_best,
        "rigs": rigs_out,
        "workers": workers,
    }


def wallet_summary(
    log_dir: Path,
    stale_after_secs: int = 300,
    now: float | None = None,
    vps_scrub: bool = False,
    mask_addresses: bool = False,
) -> dict[str, Any]:
    """Aggregate watch-only wallet state across rigs (deduplicated by address)."""
    by_rig = _latest_by_rig(
        log_dir,
        stale_after_secs=stale_after_secs,
        now=now,
        vps_scrub=vps_scrub,
        mask_addresses=mask_addresses,
    )
    seen_sets: set[tuple[str, ...]] = set()
    mature_xsl = 0.0
    immature_xsl = 0.0
    total_xsl = 0.0
    utxo_count = 0
    addresses: list[str] = []
    immature_blocks: list[dict[str, Any]] = []
    recent_events: list[dict[str, Any]] = []
    configured = False

    for rec in by_rig.values():
        wo = rec.get("watch_only") or {}
        if not wo.get("ok"):
            continue
        configured = True
        addr_key = tuple(wo.get("addresses") or [wo.get("masked_address") or ""])
        if addr_key in seen_sets:
            continue
        seen_sets.add(addr_key)
        mature_xsl += float(wo.get("mature_xsl") or 0.0)
        immature_xsl += float(wo.get("immature_xsl") or 0.0)
        total_xsl += float(wo.get("total_xsl") or 0.0)
        utxo_count += int(wo.get("utxo_count") or 0)
        for a in wo.get("addresses") or []:
            if a not in addresses:
                addresses.append(a)
        immature_blocks.extend(wo.get("immature_blocks") or [])
        recent_events.extend(wo.get("recent_events") or [])

    immature_blocks.sort(key=lambda b: int(b.get("height") or 0), reverse=True)
    recent_events.sort(key=lambda e: int(e.get("timestamp") or 0), reverse=True)

    return {
        "ok": configured,
        "configured": configured,
        "addresses": addresses,
        "masked_address": (
            addresses[0]
            if len(addresses) == 1
            else (f"{addresses[0]} (+{len(addresses) - 1})" if addresses else None)
        ),
        "utxo_count": utxo_count,
        "mature_xsl": round(mature_xsl, 8),
        "immature_xsl": round(immature_xsl, 8),
        "total_xsl": round(total_xsl, 8),
        "immature_blocks": immature_blocks[:20],
        "recent_events": recent_events[:25],
    }


def load_history(
    log_dir: Path,
    hours: float = 6.0,
    rig_id: str | None = None,
    max_points: int = 5000,
    now: float | None = None,
) -> dict[str, Any]:
    """Load bounded history points plus Avg/Peak/Min/Span summary statistics."""
    clean_rig = validate_rig_id(rig_id) if rig_id else None
    current_ts = time.time() if now is None else now
    cutoff = current_ts - hours * 3600.0
    # fixed time-bucket downsampling: uniform resolution across windows, memory <= ~max_points buckets
    window_secs = max(60.0, hours * 3600.0)
    bucket_sec = max(60.0, window_secs / max(1, max_points))
    buckets: dict[tuple[str, int], dict[str, Any]] = {}
    peak_hps_raw: float | None = None
    min_hps_raw: float | None = None
    key = logcrypt.load_key(log_dir)
    # only read daily files that overlap the requested window (by filename date)
    cutoff_date = datetime.fromtimestamp(cutoff, tz=timezone.utc).date()

    for path in _iter_log_files(log_dir):
        fdate = _log_file_date(path)
        if fdate is not None and fdate < cutoff_date:
            continue
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(logcrypt.decrypt_line(stripped, key))
                        t = _parse_ts(str(rec["collected_at"]))
                    except Exception:
                        continue
                    if t < cutoff:
                        continue
                    rid = _record_rig_id(rec)
                    if clean_rig is not None and rid != clean_rig:
                        continue
                    hh = rec.get("host_health") or {}
                    derived = rec.get("derived") or {}
                    base_hps = derived.get("total_hashrate_hps")
                    pool_add = 0.0
                    hps_val = base_hps
                    if clean_rig is None and rec.get("collector_transport") != "pool-only":
                        pool_workers_hps = [
                            float(wk["hashrate_hps"])
                            for wk in (rec.get("workers") or [])
                            if isinstance(wk, dict)
                            and wk.get("source") == "pool_api"
                            and wk.get("hashrate_hps") is not None
                        ]
                        if pool_workers_hps:
                            pool_add = sum(pool_workers_hps)
                            hps_val = round(float(base_hps or 0.0) + pool_add, 2)
                        else:
                            pm = rec.get("pool_miner")
                            pool_local_active = bool(((rec.get("miners") or {}).get("pool") or {}).get("active"))
                            if (
                                not pool_local_active
                                and isinstance(pm, dict)
                                and pm.get("ok")
                                and pm.get("total_hashrate_hps") is not None
                            ):
                                pool_add = float(pm["total_hashrate_hps"])
                                hps_val = round(float(base_hps or 0.0) + pool_add, 2)
                    if hps_val is not None:
                        hv = float(hps_val)
                        if peak_hps_raw is None or hv > peak_hps_raw:
                            peak_hps_raw = hv
                        if min_hps_raw is None or hv < min_hps_raw:
                            min_hps_raw = hv
                    tctl_val = hh.get("temp_c", hh.get("tctl_c"))
                    bk = (rid, int(t // bucket_sec))
                    agg = buckets.get(bk)
                    if agg is None:
                        agg = buckets[bk] = {
                            "t": t, "rig_id": rid,
                            "hps_s": 0.0, "hps_n": 0,
                            "base_s": 0.0, "base_n": 0,
                            "pool_s": 0.0, "pool_n": 0,
                            "tctl_s": 0.0, "tctl_n": 0,
                        }
                    if t > agg["t"]:
                        agg["t"] = t
                    if hps_val is not None:
                        agg["hps_s"] += float(hps_val); agg["hps_n"] += 1
                    if base_hps is not None:
                        agg["base_s"] += float(base_hps); agg["base_n"] += 1
                    agg["pool_s"] += float(pool_add); agg["pool_n"] += 1
                    if tctl_val is not None:
                        agg["tctl_s"] += float(tctl_val); agg["tctl_n"] += 1
        except OSError:
            continue

    points: list[dict[str, Any]] = []
    for agg in buckets.values():
        points.append(
            {
                "t": agg["t"],
                "rig_id": agg["rig_id"],
                "hps": round(agg["hps_s"] / agg["hps_n"], 2) if agg["hps_n"] else None,
                "base_hps": round(agg["base_s"] / agg["base_n"], 2) if agg["base_n"] else None,
                "pool_hps": round(agg["pool_s"] / agg["pool_n"], 2) if agg["pool_n"] else 0.0,
                "tctl": round(agg["tctl_s"] / agg["tctl_n"], 1) if agg["tctl_n"] else None,
            }
        )
    points.sort(key=lambda p: p["t"])
    if len(points) > max_points:
        points = points[-max_points:]

    hps_vals = [float(p["hps"]) for p in points if p.get("hps") is not None]
    temp_vals = [float(p["tctl"]) for p in points if p.get("tctl") is not None]
    summary = {
        "count": len(points),
        "avg_hps": round(sum(hps_vals) / len(hps_vals), 2) if hps_vals else None,
        "peak_hps": round(peak_hps_raw, 2) if peak_hps_raw is not None else (round(max(hps_vals), 2) if hps_vals else None),
        "min_hps": round(min_hps_raw, 2) if min_hps_raw is not None else (round(min(hps_vals), 2) if hps_vals else None),
        "avg_temp": round(sum(temp_vals) / len(temp_vals), 1) if temp_vals else None,
        "peak_temp": round(max(temp_vals), 1) if temp_vals else None,
        "min_temp": round(min(temp_vals), 1) if temp_vals else None,
        "span_secs": round(points[-1]["t"] - points[0]["t"], 1) if len(points) >= 2 else 0.0,
    }
    return {"points": points, "summary": summary}


def health_summary(
    log_dir: Path, start_time: float, auth_mode: str, version: str
) -> dict[str, Any]:
    """Return server and telemetry health summary without filesystem paths."""
    rec = latest_record(log_dir)
    files = _iter_log_files(log_dir)
    non_empty = 0
    for p in files:
        try:
            if p.stat().st_size > 0:
                non_empty += 1
        except OSError:
            continue
    return {
        "ok": True,
        "version": version,
        "schema_version": rec.get("schema_version", 1) if rec else 2,
        "last_record": rec.get("collected_at") if rec else None,
        "log_files": non_empty,
        "server_uptime_s": max(0, int(time.time() - start_time)),
        "auth_mode": auth_mode,
        "schnorr_backend": schnorr_backend(),
    }
