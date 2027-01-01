"""Multi-rig local/SSH telemetry collector for ScrupleOS (JSONL v2)."""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote, urlparse

from .auth import sign_ingest_payload
from .crypto import RIG_ID_RE, mask_address, parse_scruple_address, validate_rig_id
from .rpc import (
    GRAINS_PER_XSL,
    ScrupleRpcClient,
    build_node_snapshot,
    build_watch_only_snapshot,
    fetch_node_snapshot,
    fetch_watch_only_snapshot,
)

SCHEMA_VERSION = 2
USER_AGENT = "scruple-os-collector/0.1 (stdlib)"
MAX_POOL_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_INGEST_RESPONSE_BYTES = 65536


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _read_bounded_http_body(resp: Any, limit: int) -> bytes:
    try:
        data = resp.read(limit + 1)
    except TypeError:
        data = resp.read()
    if len(data) > limit:
        raise ValueError("HTTP response exceeded maximum size")
    return data

DEFAULT_MINER_UNITS = [
    "scruple-miner",
    "scruple-pool-miner",
    "scruple-solo-night",
    "scruple-node",
]

POOL_SCALAR_FIELDS = (
    "pool_name",
    "network",
    "protocol",
    "height",
    "fee_bps",
    "coinbase_maturity",
    "min_payout_grains",
    "block_reward_grains",
    "target_block_time_secs",
    "avg_block_time_secs",
    "last_block_timestamp",
    "active_workers",
    "unique_miners_connected",
    "pool_hashrate_hps",
    "pool_hashrate_1h_hps",
    "network_difficulty_hashes",
    "network_hashrate_hps",
    "pool_network_share_pct",
    "current_effort_pct",
    "expected_block_eta_secs",
    "blocks_found",
    "blocks_confirmed",
    "total_paid_grains",
    "circulating_supply_grains",
    "randomx_epoch",
    "randomx_blocks_until_rotation",
    "randomx_epoch_progress_pct",
    "mempool_txs",
    "mempool_bytes",
    "mempool_median_fee_per_byte",
)


@dataclass(slots=True)
class CollectorTarget:
    rig_id: str = field(default_factory=lambda: socket.gethostname().split(".")[0] or "local")
    transport: str = "local"  # "local" | "ssh"
    ssh_host: str = ""
    rpc_url: str = "http://127.0.0.1:18332"
    node_data_dir: Path | None = None
    rpc_cookie_file: Path | None = None
    expected_hugepages: int = 0
    expected_governor: str = ""
    window_start_hour: int = 0
    window_end_hour: int = 24
    rated_tdp_watts: float | None = None
    external_apis: bool = False
    pool_api_url: str = "https://scruple.eu/api/v1/stats"
    pool_miner_api_enabled: bool = False
    extra_pool_urls: list[str] = field(default_factory=list)
    faucet_api_url: str = ""
    rate_url: str = ""
    rate_json_key: str = "last_sats"
    miner_units: list[str] = field(default_factory=lambda: list(DEFAULT_MINER_UNITS))
    watch_only_addresses: list[str] = field(default_factory=list)
    mask_addresses: bool = True
    richlist_addresses: list[str] = field(default_factory=list)
    log_dir: Path = field(default_factory=lambda: Path("./logs"))
    timeout: int = 15


def build_collect_script(units: list[str], sample_rapl: bool = True) -> str:
    """Build shell collection script for local or SSH execution (scrubbed flags only)."""
    unit_list = " ".join(
        u for u in units if re.match(r"^[a-zA-Z0-9@._-]+$", u)
    )
    rapl_sleep = "sleep 0.25" if sample_rapl else ":"
    return f"""set -u
echo "===HOSTNAME==="
hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown
echo "===TIME_LOCAL==="
date +%H
echo "===LANIP==="
hostname -I 2>/dev/null | awk '{{print $1}}' || true
echo "===CPUMODEL==="
sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo 2>/dev/null | head -1 || true
echo "===UNITS==="
for u in {unit_list}; do
  act=$(systemctl --user is-active "$u" 2>/dev/null || echo inactive)
  ena=$(systemctl --user is-enabled "$u" 2>/dev/null | head -1 || echo disabled)
  aerts=$(systemctl --user show -p ActiveEnterTimestamp --value "$u" 2>/dev/null || true)
  execs=$(systemctl --user show -p ExecStart --value "$u" 2>/dev/null | tr '\\n' ' ' || true)
  thr=$(printf "%s" "$execs" | grep -oE '(--threads|-t)(=|[[:space:]]+)[0-9]+' | grep -oE '[0-9]+' | head -1 || true)
  psch=$(printf "%s" "$execs" | grep -oE 'wss?://' | head -1 | tr -d ':/' || true)
  pay=$(printf "%s" "$execs" | grep -oE 'xsl1:[0-9a-zA-Z]+' | head -1 || true)
  nol=0
  case "$execs" in *--no-listen*) nol=1 ;; esac
  upt=""
  if [ "$act" = "active" ] && [ -n "$aerts" ]; then
    ep=$(date -d "$aerts" +%s 2>/dev/null || true)
    now=$(date +%s 2>/dev/null || true)
    if [ -n "$ep" ] && [ -n "$now" ] && [ "$now" -ge "$ep" ]; then upt=$((now - ep)); fi
  fi
  printf "%s|%s|%s|threads=%s;pool_scheme=%s;payout=%s;no_listen=%s;uptime_secs=%s\\n" "$u" "$act" "$ena" "$thr" "$psch" "$pay" "$nol" "$upt"
done
echo "===MEMINFO==="
grep -E '^(HugePages_Total|HugePages_Free|MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null || true
echo "===GOVERNORS==="
for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
  [ -r "$f" ] && cat "$f"
done | sort -u
echo "===CPUMHZ==="
awk -F': ' '/^cpu MHz/{{s+=$2; c++}} END{{if(c>0) printf "%.2f\\n", s/c}}' /proc/cpuinfo 2>/dev/null || true
echo "===LOADAVG==="
cat /proc/loadavg 2>/dev/null || true
echo "===HWMON==="
for d in /sys/class/hwmon/hwmon*; do
  [ -r "$d/name" ] || continue
  n=$(cat "$d/name" 2>/dev/null || true)
  for tf in "$d"/temp*_input; do
    [ -r "$tf" ] || continue
    lbl_f="${{tf%_input}}_label"
    lbl=""
    [ -r "$lbl_f" ] && lbl=$(cat "$lbl_f" 2>/dev/null || true)
    printf "temp|%s|%s|%s|%s\\n" "$n" "$(basename "$tf")" "$lbl" "$(cat "$tf" 2>/dev/null || true)"
  done
  for ff in "$d"/fan*_input; do
    [ -r "$ff" ] || continue
    printf "fan|%s|%s|%s\\n" "$n" "$(basename "$ff")" "$(cat "$ff" 2>/dev/null || true)"
  done
done
echo "===RAPL==="
rapl_f="/sys/class/powercap/intel-rapl:0/energy_uj"
if [ -r "$rapl_f" ]; then
  e1=$(cat "$rapl_f" 2>/dev/null || true)
  t1=$(date +%s%N 2>/dev/null || true)
  {rapl_sleep}
  e2=$(cat "$rapl_f" 2>/dev/null || true)
  t2=$(date +%s%N 2>/dev/null || true)
  printf "rapl|%s|%s|%s|%s\\n" "$e1" "$t1" "$e2" "$t2"
fi
echo "===SOLO_JOURNAL==="
for u in scruple-miner scruple-solo-night; do
  journalctl --user -u "$u" -n 40 --no-pager --output=short-unix 2>/dev/null || true
done
echo "===POOL_JOURNAL==="
journalctl --user -u scruple-pool-miner -n 40 --no-pager --output=short-unix 2>/dev/null || true
echo "===NODE_JOURNAL==="
journalctl --user -u scruple-node -n 25 --no-pager --output=short-unix 2>/dev/null || true
echo "===END==="
"""


def parse_sections(raw: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in raw.splitlines():
        m = re.match(r"^===([A-Z0-9_]+)===$", line.strip())
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def _parse_scrubbed_unit_meta(raw_meta: str) -> dict[str, Any]:
    """Parse scrubbed `key=val;...` unit flags or fallback to legacy fixture flags."""
    if raw_meta.startswith("threads=") or ";pool_scheme=" in raw_meta:
        kv: dict[str, str] = {}
        for item in raw_meta.split(";"):
            if "=" in item:
                k, v = item.split("=", 1)
                kv[k.strip()] = v.strip()
        thr = int(kv["threads"]) if kv.get("threads", "").isdigit() else None
        psch = kv.get("pool_scheme", "").lower()
        pool_transport = psch if psch in ("ws", "wss") else "unknown"
        payout = kv.get("payout") or None
        no_listen = kv.get("no_listen") == "1"
        upt = int(kv["uptime_secs"]) if kv.get("uptime_secs", "").isdigit() else None
        return {
            "threads": thr,
            "pool_transport": pool_transport,
            "payout_address": payout,
            "no_listen": no_listen,
            "uptime_secs": upt,
        }
    pay_m = re.search(r"(xsl1:[0-9a-zA-Z]+)", raw_meta or "")
    return {
        "threads": _extract_threads(raw_meta),
        "pool_transport": _extract_pool_transport(raw_meta),
        "payout_address": pay_m.group(1) if pay_m else None,
        "no_listen": "--no-listen" in (raw_meta or ""),
        "uptime_secs": None,
    }


def parse_units(text: str) -> dict[str, dict[str, Any]]:
    units: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split("|", 3)
        if len(parts) < 3:
            continue
        name = parts[0].strip()
        active = parts[1].strip()
        enabled = parts[2].strip()
        meta_str = parts[3].strip() if len(parts) > 3 else ""
        parsed = _parse_scrubbed_unit_meta(meta_str)
        units[name] = {
            "active_raw": active,
            "enabled_raw": enabled,
            "active": active == "active",
            "enabled": enabled == "enabled",
            **parsed,
        }
    return units


def parse_meminfo(text: str) -> dict[str, int | None]:
    vals: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_]+):\s+(\d+)", line.strip())
        if m:
            vals[m.group(1)] = int(m.group(2))
    total_kb = vals.get("MemTotal")
    avail_kb = vals.get("MemAvailable")
    used_mib = (
        round((total_kb - avail_kb) / 1024)
        if total_kb is not None and avail_kb is not None
        else None
    )
    return {
        "hugepages_total": vals.get("HugePages_Total"),
        "hugepages_free": vals.get("HugePages_Free"),
        "mem_total_mib": round(total_kb / 1024) if total_kb is not None else None,
        "mem_used_mib": used_mib,
    }


def parse_governors(text: str) -> tuple[str | None, bool]:
    govs = [line.strip() for line in text.splitlines() if line.strip()]
    if not govs:
        return None, False
    unique = sorted(set(govs))
    if len(unique) == 1:
        return unique[0], True
    return f"mixed({','.join(unique)})", False


def parse_hwmon(text: str) -> dict[str, Any]:
    """Parse AMD (k10temp/zenpower), Intel (coretemp), and generic thermal/fan sensors."""
    temps_by_driver: dict[str, list[tuple[str, str, float]]] = {}
    fans: list[int] = []

    for line in text.splitlines():
        parts = line.split("|")
        if not parts:
            continue
        if parts[0] == "temp" and len(parts) >= 5:
            driver = parts[1].strip().lower()
            node = parts[2].strip().lower()
            label = parts[3].strip().lower()
            try:
                c = round(int(parts[4].strip()) / 1000.0, 1)
            except ValueError:
                continue
            temps_by_driver.setdefault(driver, []).append((node, label, c))
        elif parts[0] == "fan" and len(parts) >= 4:
            try:
                rpm = int(parts[3].strip())
                if rpm >= 0:
                    fans.append(rpm)
            except ValueError:
                pass
        elif line.startswith("tctl="):
            try:
                c = round(int(line.split("=", 1)[1].strip()) / 1000.0, 1)
                temps_by_driver.setdefault("k10temp", []).append(("temp1_input", "tctl", c))
            except ValueError:
                pass
        elif line.startswith("tccd="):
            try:
                c = round(int(line.split("=", 1)[1].strip()) / 1000.0, 1)
                temps_by_driver.setdefault("k10temp", []).append(("temp3_input", "tccd1", c))
            except ValueError:
                pass

    tctl_c: float | None = None
    tccd_c: float | None = None
    temp_c: float | None = None
    sensor: str | None = None

    for drv in ("k10temp", "zenpower", "coretemp", "cpu_thermal", "acpitz"):
        entries = temps_by_driver.get(drv)
        if not entries:
            continue
        sensor = drv
        if drv in ("k10temp", "zenpower"):
            for node, label, val in entries:
                if "tctl" in label or node == "temp1_input":
                    if tctl_c is None:
                        tctl_c = val
                elif "tccd" in label or node == "temp3_input":
                    if tccd_c is None:
                        tccd_c = val
            temp_c = tctl_c if tctl_c is not None else entries[0][2]
            if tctl_c is None:
                tctl_c = temp_c
        elif drv == "coretemp":
            pkg = [val for _n, lbl, val in entries if "package" in lbl]
            temp_c = pkg[0] if pkg else entries[0][2]
            tctl_c = temp_c
        else:
            temp_c = entries[0][2]
            tctl_c = temp_c
        break

    if temp_c is None and temps_by_driver:
        first_drv = next(iter(temps_by_driver))
        sensor = first_drv
        temp_c = temps_by_driver[first_drv][0][2]
        tctl_c = temp_c

    return {
        "temp_c": temp_c,
        "tctl_c": tctl_c,
        "tccd_c": tccd_c,
        "temp_sensor": sensor,
        "fan_rpm": max(fans) if fans else None,
    }


def parse_direct_watts(text: str) -> tuple[float | None, str | None]:
    """Parse direct OS power sensor line: watts|<val>|<source>."""
    for line in text.splitlines():
        if not line.startswith("watts|"):
            continue
        parts = line.split("|")
        if len(parts) < 3:
            continue
        try:
            watts = float(parts[1].strip())
        except ValueError:
            continue
        if 0.1 <= watts <= 2000.0:
            src = re.sub(r"[^a-zA-Z0-9._-]", "", parts[2].strip())[:32] or "os"
            return round(watts, 1), src
    return None, None


def parse_rapl(text: str) -> float | None:
    """Compute package power in Watts from two RAPL energy_uj readings."""
    for line in text.splitlines():
        if not line.startswith("rapl|"):
            continue
        parts = line.split("|")
        if len(parts) != 5:
            continue
        try:
            e1, t1, e2, t2 = (int(p.strip()) for p in parts[1:])
        except ValueError:
            continue
        dt_ns = t2 - t1
        de_uj = e2 - e1
        if dt_ns <= 0 or de_uj < 0:
            return None
        watts = (de_uj / 1_000_000.0) / (dt_ns / 1_000_000_000.0)
        if 0.1 <= watts <= 2000.0:
            return round(watts, 1)
    return None


def _extract_journal_unix_ts(line: str) -> float | None:
    m = re.match(r"^\s*(\d{10}(?:\.\d+)?)\s+", line)
    return float(m.group(1)) if m else None


def parse_solo_journal(text: str, now_ts: float) -> dict[str, Any]:
    pat = re.compile(
        r"\[miner\]\s+height=(\d+)\s+hashrate=([0-9]+(?:\.[0-9]+)?)\s+H/s"
        r"\s+total_hashes=(\d+)\s+blocks_found=(\d+)"
    )
    for line in reversed(text.splitlines()):
        m = pat.search(line)
        if m:
            ts = _extract_journal_unix_ts(line)
            age = max(0, int(now_ts - ts)) if ts is not None else None
            return {
                "hashrate_hps": float(m.group(2)),
                "height": int(m.group(1)),
                "total_hashes": int(m.group(3)),
                "blocks_found": int(m.group(4)),
                "sample_age_secs": age,
            }
    return {
        "hashrate_hps": None,
        "height": None,
        "total_hashes": None,
        "blocks_found": None,
        "sample_age_secs": None,
    }


def parse_pool_journal(text: str, now_ts: float) -> dict[str, Any]:
    pat = re.compile(
        r"\[pool-miner\]\s+conn=(true|false)\s+h=(\d+)\s+hashrate=([0-9]+(?:\.[0-9]+)?)\s+H/s"
        r"\s+accepted=(\d+)\s+rejected=(\d+)\s+blocks=(\d+)\s+pending=(\d+)\s+gr"
    )
    for line in reversed(text.splitlines()):
        m = pat.search(line)
        if m:
            ts = _extract_journal_unix_ts(line)
            age = max(0, int(now_ts - ts)) if ts is not None else None
            pending_grains = int(m.group(7))
            return {
                "conn": m.group(1) == "true",
                "height": int(m.group(2)),
                "hashrate_hps": float(m.group(3)),
                "accepted": int(m.group(4)),
                "rejected": int(m.group(5)),
                "blocks": int(m.group(6)),
                "pending_grains": pending_grains,
                "pending_xsl": round(pending_grains / GRAINS_PER_XSL, 8),
                "sample_age_secs": age,
            }
    return {
        "conn": None,
        "height": None,
        "hashrate_hps": None,
        "accepted": None,
        "rejected": None,
        "blocks": None,
        "pending_grains": None,
        "pending_xsl": None,
        "sample_age_secs": None,
    }


def _extract_threads(exec_args: str) -> int | None:
    m = re.search(r"--threads(?:\s+|=)(\d+)", exec_args or "")
    return int(m.group(1)) if m else None


def _extract_pool_transport(exec_args: str) -> str:
    m = re.search(r"--pool(?:\s+|=)(\S+)", exec_args or "")
    if not m:
        return "unknown"
    url = m.group(1).lower()
    if url.startswith("wss://"):
        return "wss"
    if url.startswith("ws://"):
        return "ws"
    return "unknown"


def cherry_pick_pool_stats(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Extract only compact scalar fields from scruple-pool-v1 stats (drops large arrays)."""
    if not isinstance(raw, dict) or "height" not in raw:
        return {"ok": False}
    out: dict[str, Any] = {"ok": True}
    for key in POOL_SCALAR_FIELDS:
        if key in raw:
            out[key] = raw.get(key)
    return out


def pool_blocks_api_url(pool_api_url: str) -> str | None:
    """Derive `/api/v1/blocks` URL from a pool `/stats` endpoint."""
    clean_url = (pool_api_url or "").strip()
    if not clean_url:
        return None
    parsed = urlparse(clean_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        return None
    path = parsed.path.rstrip("/")
    if path.endswith("/stats"):
        new_path = path[: -len("/stats")] + "/blocks"
    else:
        new_path = "/api/v1/blocks"
    return f"{parsed.scheme}://{parsed.netloc}{new_path}"


def pool_miner_api_url(pool_api_url: str, address: str) -> str | None:
    """Derive `/api/v1/miner/<addr>` URL from a pool `/stats` endpoint."""
    clean_url = (pool_api_url or "").strip()
    clean_addr = (address or "").strip()
    if not clean_url or not clean_addr:
        return None
    parsed = urlparse(clean_url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        return None
    encoded = quote(clean_addr, safe=":")
    path = parsed.path.rstrip("/")
    if path.endswith("/stats"):
        new_path = path[: -len("/stats")] + f"/miner/{encoded}"
    else:
        new_path = f"/api/v1/miner/{encoded}"
    return f"{parsed.scheme}://{parsed.netloc}{new_path}"


def fetch_pool_miner_merged(
    pool_api_url: str, addresses: list[str], timeout: int
) -> dict[str, Any] | None:
    """Fetch `/miner/<addr>` for every watch address and merge into one
    schema-shaped record so `_pool_api_workers` sees all pool workers."""
    if not (pool_api_url or "").strip() or not addresses:
        return None
    merged: dict[str, Any] = {
        "found": True,
        "pool_name": "scruple.eu",
        "active_workers": [],
        "worker_totals": [],
        "account": {"pending_grains": 0, "paid_grains": 0, "blocks_found": 0},
    }
    for addr in addresses:
        url = pool_miner_api_url(pool_api_url, addr)
        raw = fetch_json(url, timeout=timeout) if url else None
        if not isinstance(raw, dict) or not raw.get("found"):
            continue
        merged["active_workers"].extend(raw.get("active_workers") or [])
        merged["worker_totals"].extend(raw.get("worker_totals") or [])
        acct = raw.get("account") or {}
        merged["account"]["pending_grains"] += acct.get("pending_grains") or 0
        merged["account"]["paid_grains"] += acct.get("paid_grains") or 0
        merged["account"]["blocks_found"] += acct.get("blocks_found") or 0
    return merged


def cherry_pick_pool_miner(
    raw: dict[str, Any] | None,
    pool_name: str | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Extract compact account, active, and recent offline workers from `/miner/<addr>`."""
    if not isinstance(raw, dict) or not raw.get("found"):
        return {"ok": False}
    acct = raw.get("account") or {}
    if not isinstance(acct, dict):
        return {"ok": False}

    current_ts = time.time() if now_ts is None else now_ts
    pending_grains = int(acct.get("pending_grains") or 0)
    paid_grains = int(acct.get("paid_grains") or 0)
    est_next_raw = raw.get("estimated_next_block_grains")
    est_next_grains = int(est_next_raw) if est_next_raw is not None else None
    pplns_pct_raw = raw.get("estimated_pplns_share_pct")
    pplns_pct = round(float(pplns_pct_raw), 4) if pplns_pct_raw is not None else None

    totals_by_name: dict[str, dict[str, Any]] = {}
    for wt in raw.get("worker_totals") or []:
        if isinstance(wt, dict) and wt.get("worker_name"):
            totals_by_name[str(wt["worker_name"])] = wt

    active_workers: list[dict[str, Any]] = []
    active_names: set[str] = set()
    for item in raw.get("active_workers") or []:
        if not isinstance(item, dict):
            continue
        wname = str(item.get("worker_name") or item.get("worker_id") or "pool-worker").strip()
        active_names.add(wname)
        tot = totals_by_name.get(wname) or {}
        hps = float(item.get("reported_hps") or 0.0)
        acc = tot.get("accepted_shares")
        rej = tot.get("rejected_shares")
        conn_s = item.get("connected_secs")
        active_workers.append(
            {
                "worker_name": wname,
                "agent": item.get("agent"),
                "hashrate_hps": round(hps, 2),
                "accepted": int(acc) if acc is not None else None,
                "rejected": int(rej) if rej is not None else None,
                "uptime_secs": int(conn_s) if conn_s is not None else None,
                "last_share_at": tot.get("last_share_at"),
                "share_difficulty": item.get("share_difficulty"),
                "best_difficulty": item.get("best_difficulty"),
                "online": True,
            }
        )

    offline_workers: list[dict[str, Any]] = []
    for wname, wt in totals_by_name.items():
        if wname in active_names or wt.get("online") is not False:
            continue
        lsa_raw = wt.get("last_share_at")
        try:
            lsa = float(lsa_raw)
        except (TypeError, ValueError):
            continue
        age_s = current_ts - lsa
        if 0 <= age_s <= 86400.0:
            acc = wt.get("accepted_shares")
            rej = wt.get("rejected_shares")
            offline_workers.append(
                {
                    "worker_name": wname,
                    "accepted": int(acc) if acc is not None else None,
                    "rejected": int(rej) if rej is not None else None,
                    "last_share_at": int(lsa),
                    "last_seen_secs": round(age_s, 1),
                    "online": False,
                }
            )

    total_hps = round(sum(float(w["hashrate_hps"]) for w in active_workers), 2)
    return {
        "ok": True,
        "pool_name": pool_name or "scruple-pool",
        "pending_grains": pending_grains,
        "pending_xsl": round(pending_grains / GRAINS_PER_XSL, 8),
        "paid_grains": paid_grains,
        "paid_xsl": round(paid_grains / GRAINS_PER_XSL, 8),
        "accepted_shares": int(acct.get("accepted_shares") or 0),
        "rejected_shares": int(acct.get("rejected_shares") or 0),
        "blocks_found": int(acct.get("blocks_found") or 0),
        "best_difficulty": acct.get("best_difficulty"),
        "last_seen": acct.get("last_seen"),
        "estimated_pplns_share_pct": pplns_pct,
        "estimated_next_block_grains": est_next_grains,
        "estimated_next_block_xsl": (
            round(est_next_grains / GRAINS_PER_XSL, 8)
            if est_next_grains is not None
            else None
        ),
        "active_worker_count": len(active_workers),
        "total_hashrate_hps": total_hps,
        "active_workers": active_workers,
        "offline_workers": offline_workers,
    }


def _fetch_json_any(url: str, timeout: int, retries: int) -> Any:
    if not url or not (url.startswith("https://") or url.startswith("http://")):
        return None
    attempts = max(1, 1 + int(retries))
    for idx in range(attempts):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    raw_bytes = _read_bounded_http_body(resp, MAX_POOL_RESPONSE_BYTES)
                    return json.loads(raw_bytes.decode("utf-8"))
                return None
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504):
                return None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError):
            pass
        if idx + 1 < attempts:
            time.sleep(0.75)
    return None


def fetch_json(url: str, timeout: int = 10, retries: int = 1) -> dict[str, Any] | None:
    data = _fetch_json_any(url, timeout, retries)
    return data if isinstance(data, dict) else None


def fetch_pool_blocks(pool_api_url: str, timeout: int = 10, limit: int = 12) -> list[dict[str, Any]]:
    """Fetch a compact recent-blocks list from a scruple-pool-v1 pool (best-effort)."""
    url = pool_blocks_api_url(pool_api_url)
    if not url:
        return []
    try:
        data = _fetch_json_any(url, timeout, 0)
    except Exception:
        return []
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for b in data[:limit]:
        if not isinstance(b, dict) or b.get("height") is None:
            continue
        try:
            height = int(b["height"])
        except (TypeError, ValueError):
            continue
        row: dict[str, Any] = {"height": height}
        hval = b.get("hash_hex") or b.get("hash")
        if isinstance(hval, str) and hval:
            row["hash"] = hval[:80]
        for k in ("reward_grains", "fee_grains", "timestamp"):
            if isinstance(b.get(k), (int, float)) and not isinstance(b.get(k), bool):
                row[k] = b[k]
        if isinstance(b.get("status"), str) and b["status"]:
            row["status"] = b["status"][:20]
        if isinstance(b.get("effort_pct"), (int, float)) and not isinstance(b.get("effort_pct"), bool):
            row["effort_pct"] = round(float(b["effort_pct"]), 1)
        out.append(row)
    return out


def detect_local_node_data_dir(
    home: Path | None = None, env: Mapping[str, str] | None = None
) -> Path | None:
    """Return the first standard local Scruple node data-dir containing a .cookie file."""
    base = home or Path.home()
    environ = os.environ if env is None else env
    candidates: list[Path] = [
        base / "scruple" / "mainnet-data",
        base / ".local" / "share" / "scruple",
        base / ".scruple",
    ]
    for env_key in ("APPDATA", "LOCALAPPDATA"):
        raw = (environ.get(env_key) or "").strip()
        if raw:
            p = Path(raw)
            candidates.append(p / "scruple" / "mainnet-data")
            candidates.append(p / "scruple")
    candidates.append(base / "Library" / "Application Support" / "scruple" / "mainnet-data")
    candidates.append(base / "Library" / "Application Support" / "scruple")

    for cand in candidates:
        try:
            if (cand / ".cookie").is_file():
                return cand
        except OSError:
            continue
    return None


def _format_windows_host_output(
    payload: dict[str, Any], now_utc: dt.datetime | None = None
) -> str:
    """Format lightweight Windows WMI/CIM telemetry into collector sectioned text."""
    now_local = (now_utc or dt.datetime.now(dt.timezone.utc)).astimezone()
    hostname = str(payload.get("hostname") or socket.gethostname().split(".")[0] or "windows").strip()
    lan_ip = str(payload.get("lan_ip") or "").strip()
    cpu_model = str(payload.get("cpu_model") or "").strip()

    units_lines: list[str] = []
    for proc in payload.get("scruple_procs") or []:
        if not isinstance(proc, dict):
            continue
        pname = str(proc.get("name") or "").lower()
        upt = proc.get("uptime_secs")
        upt_s = str(int(upt)) if isinstance(upt, (int, float)) and upt >= 0 else ""
        if "node" in pname:
            units_lines.append(f"scruple-node|active|enabled|threads=;pool_scheme=;payout=;no_listen=0;uptime_secs={upt_s}")
        elif "pool" in pname:
            units_lines.append(f"scruple-pool-miner|active|enabled|threads=;pool_scheme=;payout=;no_listen=0;uptime_secs={upt_s}")
        elif "scruple" in pname:
            units_lines.append(f"scruple-miner|active|enabled|threads=;pool_scheme=;payout=;no_listen=0;uptime_secs={upt_s}")

    mem_lines: list[str] = []
    if payload.get("mem_total_kb") is not None:
        mem_lines.append(f"MemTotal: {int(payload['mem_total_kb'])} kB")
    if payload.get("mem_avail_kb") is not None:
        mem_lines.append(f"MemAvailable: {int(payload['mem_avail_kb'])} kB")

    mhz_s = ""
    if payload.get("cpu_mhz") is not None:
        try:
            mhz_s = f"{float(payload['cpu_mhz']):.2f}"
        except (TypeError, ValueError):
            mhz_s = ""

    load_s = ""
    if payload.get("cpu_load_pct") is not None:
        try:
            cpus = max(1, int(payload.get("logical_cpus") or 1))
            load_val = (float(payload["cpu_load_pct"]) / 100.0) * cpus
            load_s = f"{load_val:.2f} 0.00 0.00 1/{cpus} 1"
        except (TypeError, ValueError):
            load_s = ""

    hwmon_lines: list[str] = []
    if payload.get("temp_c") is not None:
        try:
            tc = float(payload["temp_c"])
            if 5.0 <= tc <= 140.0:
                drv = re.sub(r"[^a-zA-Z0-9._-]", "", str(payload.get("temp_sensor") or "lhm")) or "lhm"
                hwmon_lines.append(f"temp|{drv}|temp1_input|package|{int(round(tc * 1000.0))}")
        except (TypeError, ValueError):
            pass

    rapl_lines: list[str] = []
    if payload.get("power_w") is not None:
        try:
            pw = float(payload["power_w"])
            if 0.1 <= pw <= 2000.0:
                psrc = re.sub(r"[^a-zA-Z0-9._-]", "", str(payload.get("power_source") or "lhm")) or "lhm"
                rapl_lines.append(f"watts|{pw:.1f}|{psrc}")
        except (TypeError, ValueError):
            pass

    parts = [
        "===HOST_OS===",
        "windows",
        "===HOSTNAME===",
        hostname,
        "===TIME_LOCAL===",
        now_local.strftime("%H"),
        "===LANIP===",
        lan_ip,
        "===CPUMODEL===",
        cpu_model,
        "===UNITS===",
        *units_lines,
        "===MEMINFO===",
        *mem_lines,
        "===GOVERNORS===",
        "===CPUMHZ===",
        mhz_s,
        "===LOADAVG===",
        load_s,
        "===HWMON===",
        *hwmon_lines,
        "===RAPL===",
        *rapl_lines,
        "===END===",
    ]
    return "\n".join(parts) + "\n"


def _collect_windows_host(timeout: int = 15) -> str:
    """Collect lightweight Windows CPU/RAM/optional LHM sensor telemetry via PowerShell."""
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$out = [ordered]@{}
$out['hostname'] = $env:COMPUTERNAME
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress)
$out['lan_ip'] = $ip
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
if ($cpu) {
  $out['cpu_model'] = ($cpu.Name -as [string]).Trim()
  $out['cpu_mhz'] = $cpu.CurrentClockSpeed
  $out['cpu_load_pct'] = $cpu.LoadPercentage
  $out['logical_cpus'] = $cpu.NumberOfLogicalProcessors
}
$os = Get-CimInstance Win32_OperatingSystem
if ($os) {
  $out['mem_total_kb'] = [int64]$os.TotalVisibleMemorySize
  $out['mem_avail_kb'] = [int64]$os.FreePhysicalMemory
}
foreach ($ns in @('root\LibreHardwareMonitor', 'root\OpenHardwareMonitor')) {
  $sensors = Get-CimInstance -Namespace $ns -ClassName Sensor 2>$null
  if ($sensors) {
    $drv = if ($ns -like '*Libre*') { 'lhm' } else { 'ohm' }
    $t = $sensors | Where-Object { $_.SensorType -eq 'Temperature' -and $_.Name -match 'Package|Tctl|Tdie|Core Average|CPU' } | Select-Object -First 1
    if ($t -and $t.Value -gt 0) { $out['temp_c'] = [double]$t.Value; $out['temp_sensor'] = $drv }
    $p = $sensors | Where-Object { $_.SensorType -eq 'Power' -and $_.Name -match 'Package|CPU Total|Cores' } | Select-Object -First 1
    if ($p -and $p.Value -gt 0) { $out['power_w'] = [double]$p.Value; $out['power_source'] = $drv }
    break
  }
}
if (-not $out.Contains('temp_c')) {
  $tz = Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature 2>$null | Select-Object -First 1
  if ($tz -and $tz.CurrentTemperature -gt 2732) {
    $c = ($tz.CurrentTemperature / 10.0) - 273.15
    if ($c -ge 20 -and $c -le 120) { $out['temp_c'] = [math]::Round($c, 1); $out['temp_sensor'] = 'acpi' }
  }
}
$now = Get-Date
$procs = @()
foreach ($pr in (Get-Process -Name 'scruple*' 2>$null)) {
  $u = $null
  if ($pr.StartTime) { $u = [int](($now - $pr.StartTime).TotalSeconds) }
  $procs += @{ name = $pr.ProcessName; uptime_secs = $u }
}
$out['scruple_procs'] = $procs
$out | ConvertTo-Json -Compress
"""
    payload: dict[str, Any] = {}
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout.strip())
            if isinstance(parsed, dict):
                payload = parsed
    except Exception:
        payload = {}
    if not payload.get("hostname"):
        payload["hostname"] = socket.gethostname().split(".")[0] or "windows"
    if not payload.get("cpu_model"):
        payload["cpu_model"] = platform.processor() or "Windows CPU"
    return _format_windows_host_output(payload)


def _format_macos_host_output(
    payload: dict[str, Any], now_utc: dt.datetime | None = None
) -> str:
    """Format lightweight macOS sysctl telemetry into collector sectioned text."""
    now_local = (now_utc or dt.datetime.now(dt.timezone.utc)).astimezone()
    hostname = str(payload.get("hostname") or socket.gethostname().split(".")[0] or "macos").strip()
    cpu_model = str(payload.get("cpu_model") or "").strip()
    mem_lines: list[str] = []
    if payload.get("mem_total_kb") is not None:
        mem_lines.append(f"MemTotal: {int(payload['mem_total_kb'])} kB")
    if payload.get("mem_avail_kb") is not None:
        mem_lines.append(f"MemAvailable: {int(payload['mem_avail_kb'])} kB")
    load_s = ""
    if payload.get("load_1m") is not None:
        try:
            load_s = f"{float(payload['load_1m']):.2f} 0.00 0.00 1/1 1"
        except (TypeError, ValueError):
            load_s = ""
    parts = [
        "===HOST_OS===",
        "macos",
        "===HOSTNAME===",
        hostname,
        "===TIME_LOCAL===",
        now_local.strftime("%H"),
        "===LANIP===",
        str(payload.get("lan_ip") or "").strip(),
        "===CPUMODEL===",
        cpu_model,
        "===UNITS===",
        "===MEMINFO===",
        *mem_lines,
        "===GOVERNORS===",
        "===CPUMHZ===",
        "===LOADAVG===",
        load_s,
        "===HWMON===",
        "===RAPL===",
        "===END===",
    ]
    return "\n".join(parts) + "\n"


def _collect_macos_host(timeout: int = 15) -> str:
    """Collect lightweight macOS CPU/RAM/load telemetry using stdlib and sysctl."""
    payload: dict[str, Any] = {
        "hostname": socket.gethostname().split(".")[0] or "macos",
        "cpu_model": platform.processor() or "Apple CPU",
    }
    try:
        payload["load_1m"] = os.getloadavg()[0]
    except OSError:
        pass
    try:
        cpu_p = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string"],
            text=True,
            capture_output=True,
            timeout=min(5, timeout),
            check=False,
        )
        if cpu_p.returncode == 0 and cpu_p.stdout.strip():
            payload["cpu_model"] = cpu_p.stdout.strip()
        mem_p = subprocess.run(
            ["sysctl", "-n", "hw.memsize"],
            text=True,
            capture_output=True,
            timeout=min(5, timeout),
            check=False,
        )
        if mem_p.returncode == 0 and mem_p.stdout.strip().isdigit():
            payload["mem_total_kb"] = int(mem_p.stdout.strip()) // 1024
    except Exception:
        pass
    return _format_macos_host_output(payload)


def _run_ssh_stdin(
    ssh_host: str, script: str, remote_cmd: list[str], timeout: int
) -> str:
    """Execute a stdin script over hardened BatchMode SSH and return stdout."""
    clean_host = (ssh_host or "").strip()
    if not clean_host or clean_host.startswith("-") or not re.match(r"^[A-Za-z0-9@._:\[\]-]+$", clean_host):
        raise ValueError(f"Invalid ssh_host: {ssh_host!r}")
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={min(10, timeout)}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "--",
            clean_host,
            *remote_cmd,
        ],
        input=script,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"SSH execution failed for {ssh_host}: {proc.stderr.strip()}"
        )
    return proc.stdout


def run_host_collect(target: CollectorTarget) -> str:
    """Run local or SSH collection script and return raw sectioned text."""
    script = build_collect_script(target.miner_units)
    if target.transport == "local":
        if sys.platform == "win32":
            return _collect_windows_host(target.timeout)
        if sys.platform == "darwin":
            return _collect_macos_host(target.timeout)
        proc = subprocess.run(
            ["bash", "-s"],
            input=script,
            text=True,
            capture_output=True,
            timeout=target.timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"local collection failed: {proc.stderr.strip()}")
        out = proc.stdout
    elif target.transport == "ssh":
        if not target.ssh_host:
            raise ValueError("ssh_host is required when transport='ssh'")
        out = _run_ssh_stdin(target.ssh_host, script, ["bash", "-s"], target.timeout)
    else:
        raise ValueError(f"Unsupported collector transport: {target.transport!r}")

    if "===END===" not in out:
        raise RuntimeError("Truncated host telemetry output (missing ===END===)")
    return out


_REMOTE_RPC_SCRIPT = r"""
import base64, json, os, urllib.request
CFG = json.loads(__CFG_JSON_STR__)
ALLOW = {"info", "mempool", "get_headers", "utxos", "address_history", "get_block"}
MAX_BYTES = 2 * 1024 * 1024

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
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise RuntimeError("rpc response too large")
    res = json.loads(raw.decode("utf-8"))
    if not res.get("ok"):
        raise RuntimeError(res.get("error") or "rpc error")
    return res.get("result")

out = {}
out["info"] = call("info")
try:
    out["mempool"] = call("mempool")
except Exception:
    out["mempool"] = {}
try:
    if CFG.get("hdr_from_height") is not None:
        hdrs = call("get_headers", {"from_height": int(CFG["hdr_from_height"]), "count": min(2000, int(CFG.get("hdr_count") or 2000))}) or {}
    else:
        hdrs = call("get_headers", {"count": 24}) or {}
    out["headers"] = hdrs.get("headers") if isinstance(hdrs, dict) else None
except Exception:
    out["headers"] = None
addr_hashes = CFG.get("addr_hashes") or []
utxo_hashes = list(addr_hashes) + [h for h in (CFG.get("extra_addr_hashes") or []) if h not in addr_hashes]
if utxo_hashes:
    out["utxos"] = call("utxos", {"addr_hashes": utxo_hashes})
if addr_hashes:
    try:
        out["history"] = call("address_history", {"addr_hashes": addr_hashes, "include_mempool": True, "limit": 15})
    except Exception:
        out["history"] = None
cb_ts = {}
for h in (CFG.get("cb_heights") or [])[:50]:
    try:
        b = call("get_block", {"height": int(h)})
        if isinstance(b, dict) and b.get("timestamp") is not None:
            cb_ts[str(int(h))] = int(b["timestamp"])
    except Exception:
        pass
out["cb_ts"] = cb_ts
print(json.dumps(out))
"""


def fetch_ssh_rpc_snapshots(
    target: CollectorTarget,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Query loopback node RPC over SSH without copying .cookie to the controller."""
    if not target.ssh_host or not target.rpc_url:
        return None, None
    clean_url = target.rpc_url.strip().rstrip("/")
    if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
        return None, None

    addr_hashes: list[str] = []
    seen_hashes: set[str] = set()
    for addr in target.watch_only_addresses:
        try:
            _, _, h = parse_scruple_address(addr)
        except ValueError:
            continue
        if h not in seen_hashes:
            seen_hashes.add(h)
            addr_hashes.append(h)

    extra_hashes: list[str] = []
    for addr in (target.richlist_addresses or []):
        try:
            _, _, hh = parse_scruple_address(addr)
        except ValueError:
            continue
        if hh not in extra_hashes:
            extra_hashes.append(hh)

    cfg_payload = {
        "rpc_url": clean_url,
        "data_dir": str(target.node_data_dir) if target.node_data_dir else "",
        "cookie_file": str(target.rpc_cookie_file) if target.rpc_cookie_file else "",
        "addr_hashes": addr_hashes,
        "extra_addr_hashes": extra_hashes,
        "timeout": min(10, target.timeout),
    }
    script = _REMOTE_RPC_SCRIPT.replace("__CFG_JSON_STR__", json.dumps(json.dumps(cfg_payload)))
    stdout = _run_ssh_stdin(target.ssh_host, script, ["python3", "-"], target.timeout)
    raw = json.loads(stdout.strip())
    info = raw.get("info")
    if not isinstance(info, dict):
        return None, None
    node_snap = build_node_snapshot(
        info,
        mempool=raw.get("mempool") if isinstance(raw.get("mempool"), dict) else None,
        headers=raw.get("headers") if isinstance(raw.get("headers"), list) else None,
    )
    watch_only: dict[str, Any] | None = None
    if (target.watch_only_addresses or target.richlist_addresses) and "utxos" in raw:
        watch_only = build_watch_only_snapshot(
            addresses=target.watch_only_addresses,
            utxos_raw=raw.get("utxos"),
            hist_raw=raw.get("history"),
            chain_height=node_snap.get("height"),
            coinbase_maturity=int(node_snap.get("coinbase_maturity") or 24),
            mask=target.mask_addresses,
            extra_addresses=target.richlist_addresses,
        )
    return node_snap, watch_only


def _extra_pool_workers(
    pools: list[dict[str, Any]], watch_addresses: list[str]
) -> list[dict[str, Any]]:
    """Pool worker rows from extra pools (e.g. pool.fiatjaf.com).

    Each entry is {"stats": <pool /api/v1/stats json>, "miners": [<pool
    /api/v1/miner/<addr> json>, ...]}. The miner JSON shares scruple.eu's
    schema (found / account / active_workers) and supplies the account-level
    accepted/rejected share counts. If only stats are available, workers are
    matched from `active_worker_list` by the truncated `address_short`."""
    rows: list[dict[str, Any]] = []
    if not pools:
        return rows
    matches: list[tuple[str, str]] = []
    for a in watch_addresses or []:
        addr = (a or "").strip()
        if not addr or ":" in addr or len(addr) < 24:
            continue  # legacy xsl1:<hex> form has no bech32m short to match
        matches.append((addr[:12], addr[-6:]))

    def _row(wid: str, hps: Any, uptime: Any, agent: Any, sd: Any, bd: Any,
             acc: Any, rej: Any, name: str) -> dict[str, Any]:
        return {
            "worker_id": wid,
            "rig_id": f"pool/{name}",
            "mode": "pool",
            "active": True,
            "enabled": True,
            "hashrate_hps": hps,
            "threads": None,
            "accepted": acc,
            "rejected": rej,
            "blocks_found": 0,
            "total_hashes": None,
            "pending_grains": None,
            "pending_xsl": None,
            "template_source": "pool-assigned",
            "transport": "pool-api",
            "uptime_secs": uptime,
            "last_share_at": None,
            "agent": agent,
            "share_difficulty": sd,
            "best_difficulty": bd,
            "schedule": "24/7",
            "source": "pool_api",
        }

    for entry in pools:
        if not isinstance(entry, dict):
            continue
        stats = entry.get("stats") if isinstance(entry.get("stats"), dict) else {}
        name = str(stats.get("pool_name") or "extra-pool").strip()
        miners = entry.get("miners") or []
        if miners:
            for raw in miners:
                if not isinstance(raw, dict):
                    continue
                acct = raw.get("account") if isinstance(raw.get("account"), dict) else {}
                acc = acct.get("accepted_shares")
                rej = acct.get("rejected_shares")
                for w in raw.get("active_workers") or []:
                    if not isinstance(w, dict):
                        continue
                    wid = str(w.get("worker_name") or w.get("worker_id") or "").strip()
                    if not wid:
                        continue
                    rows.append(_row(
                        wid, w.get("reported_hps"), w.get("connected_secs"),
                        w.get("agent"), w.get("share_difficulty"),
                        w.get("best_difficulty"), acc, rej, name,
                    ))
            continue
        # stats-only fallback: match by truncated address_short
        for w in stats.get("active_worker_list") or []:
            if not isinstance(w, dict):
                continue
            short = str(w.get("address_short") or "")
            if not any(short.startswith(pfx) and short.endswith(sfx) for pfx, sfx in matches):
                continue
            wid = str(w.get("worker_name") or w.get("worker_id") or "").strip()
            if not wid:
                continue
            rows.append(_row(
                wid, w.get("reported_hps"), w.get("connected_secs"), w.get("agent"),
                w.get("share_difficulty"), w.get("best_difficulty"), None, None, name,
            ))
    return rows


def _pool_api_workers(pool_miner: dict[str, Any]) -> list[dict[str, Any]]:
    """Build worker rows from the cherry-picked compact pool_miner dict
    (ok/worker_name/hashrate_hps/accepted/rejected/uptime_secs)."""
    if not (pool_miner.get("ok") or pool_miner.get("found")):
        return []
    pm_pool_name = pool_miner.get("pool_name") or "scruple-pool"
    totals_by_name: dict[str, dict[str, Any]] = {
        wt.get("worker_name"): wt
        for wt in pool_miner.get("worker_totals") or []
        if wt.get("worker_name")
    }
    account = pool_miner.get("account") or {}
    rows: list[dict[str, Any]] = []
    for pw in pool_miner.get("active_workers") or []:
        name = pw.get("worker_name") or pw.get("worker_id")
        wt = totals_by_name.get(name, {})
        rows.append(
            {
                "worker_id": name,
                "rig_id": f"pool/{pm_pool_name}",
                "mode": "pool",
                "active": True,
                "enabled": True,
                "hashrate_hps": pw.get("hashrate_hps", pw.get("reported_hps")),
                "threads": None,
                "accepted": pw.get("accepted", wt.get("accepted_shares", 0)),
                "rejected": pw.get("rejected", wt.get("rejected_shares", 0)),
                "blocks_found": pool_miner.get("blocks_found", account.get("blocks_found", 0)),
                "total_hashes": wt.get("accepted_work"),
                "pending_grains": pool_miner.get("pending_grains", account.get("pending_grains")),
                "pending_xsl": pool_miner.get("pending_xsl"),
                "template_source": "pool-assigned",
                "transport": "pool-api",
                "uptime_secs": pw.get("uptime_secs", pw.get("connected_secs")),
                "last_share_at": pw.get("last_share_at") or wt.get("last_share_at"),
                "agent": pw.get("agent"),
                "share_difficulty": pw.get("share_difficulty"),
                "best_difficulty": pw.get("best_difficulty"),
                "schedule": "24/7",
                "source": "pool_api",
            }
        )
    return rows


_LOG_PATH_RE = re.compile(r"/(?:home|root|opt|var|etc|tmp|srv|run)/[^\s\"'\]\)]+")
_LOG_AUTH_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_LOG_NSEC_RE = re.compile(r"\bnsec1[02-9ac-hj-np-z]+\b")
_LOG_JOURNAL_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+\S+\s+(.*)$")


def _scrub_log_lines(sec: dict[str, str], limit: int = 40) -> list[str]:
    """Extract, scrub, and merge recent solo/pool/node journal lines safely."""
    rows: list[tuple[float, int, str]] = []
    idx = 0
    for src, key in (("solo", "SOLO_JOURNAL"), ("pool", "POOL_JOURNAL"), ("node", "NODE_JOURNAL")):
        raw = sec.get(key, "")
        for line in raw.splitlines():
            clean = line.strip()
            if not clean:
                continue
            ts_val = 0.0
            ts_str = "--:--:--"
            body = clean
            m = _LOG_JOURNAL_RE.match(clean)
            if m:
                try:
                    ts_val = float(m.group(1))
                    ts_str = dt.datetime.fromtimestamp(ts_val, tz=dt.timezone.utc).strftime("%H:%M:%S")
                except (OSError, OverflowError, ValueError):
                    ts_val = 0.0
                body = m.group(2).strip()
            body = _LOG_NSEC_RE.sub("[nsec-redacted]", body)
            body = _LOG_AUTH_RE.sub(lambda mm: f"{mm.group(1)} [redacted]", body)
            body = body.replace(".cookie", "[cookie]")
            body = _LOG_PATH_RE.sub("[path]", body)
            if len(body) > 220:
                body = body[:217] + "..."
            rows.append((ts_val, idx, f"{ts_str} [{src}] {body}"))
            idx += 1
    rows.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in rows[-limit:]]


def _build_solo_coinbase_ledger(target: CollectorTarget, watch_only: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Persistent on-chain coinbase ledger from UTXO coinbase outputs (survives later spends)."""
    log_dir = Path(target.log_dir) if target.log_dir else Path("data/logs")
    cache_path = log_dir.parent / "solo_coinbases.json"
    entries: dict[tuple[str, int, int], dict[str, Any]] = {}
    try:
        if cache_path.is_file():
            old = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(old, list):
                for e in old:
                    if isinstance(e, dict) and e.get("hash") and e.get("height") is not None:
                        k = (str(e["hash"]), int(e["height"]), int(e.get("out_index") or 0))
                        entries[k] = e
    except Exception:
        pass

    current = (watch_only or {}).get("coinbase_utxos") if isinstance(watch_only, dict) else None
    if not current and not entries:
        return []
    for c in (current or []):
        try:
            k = (str(c["hash"]), int(c["height"]), int(c.get("out_index") or 0))
        except (KeyError, TypeError, ValueError):
            continue
        prev = entries.get(k) or {}
        entries[k] = {
            "hash": k[0],
            "height": k[1],
            "out_index": k[2],
            "amount_grains": int(c["amount_grains"]),
            "timestamp": prev.get("timestamp"),
        }

    missing = sorted({k[1] for k in entries if not entries[k].get("timestamp")})[:40]
    ts_map: dict[str, int] = {}
    if missing:
        cfg_payload = {
            "rpc_url": (target.rpc_url or "http://127.0.0.1:18332").strip().rstrip("/"),
            "data_dir": str(target.node_data_dir) if target.node_data_dir else "",
            "cookie_file": str(target.rpc_cookie_file) if target.rpc_cookie_file else "",
            "addr_hashes": [],
            "extra_addr_hashes": [],
            "cb_heights": missing,
            "timeout": min(8, target.timeout or 8),
        }
        try:
            if target.transport == "ssh" and target.ssh_host:
                script = _REMOTE_RPC_SCRIPT.replace("__CFG_JSON_STR__", json.dumps(json.dumps(cfg_payload)))
                raw = json.loads(_run_ssh_stdin(target.ssh_host, script, ["python3", "-"], target.timeout).strip())
                ts_map = raw.get("cb_ts") or {}
            elif target.rpc_url and target.transport != "pool-only":
                ddir = target.node_data_dir or detect_local_node_data_dir()
                cli = ScrupleRpcClient(rpc_url=target.rpc_url, data_dir=ddir, cookie_file=target.rpc_cookie_file, timeout=min(8, target.timeout or 8))
                for h in missing:
                    b = cli.call("get_block", {"height": int(h)})
                    if isinstance(b, dict) and b.get("timestamp") is not None:
                        ts_map[str(int(h))] = int(b["timestamp"])
        except Exception:
            ts_map = {}
        for key_e, ent in entries.items():
            ts = ts_map.get(str(key_e[1]))
            if ts is not None:
                ent["timestamp"] = int(ts)

    out_list = sorted(
        [e for e in entries.values() if isinstance(e.get("timestamp"), int) and e["amount_grains"] > 0],
        key=lambda d: -int(d["height"]),
    )[:200]
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_name(cache_path.name + f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(list(entries.values())[-200:], separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, cache_path)
    except OSError:
        pass
    return out_list


def build_record(
    *,
    target: CollectorTarget,
    host_raw: str,
    node_snap: dict[str, Any] | None = None,
    watch_only: dict[str, Any] | None = None,
    pool_raw: dict[str, Any] | None = None,
    pool_miner_raw: dict[str, Any] | None = None,
    extra_pools: list[dict[str, Any]] | None = None,
    rate_raw: dict[str, Any] | None = None,
    pool_blocks: list[dict[str, Any]] | None = None,
    solo_coinbases: list[dict[str, Any]] | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Assemble a JSONL v2 telemetry record (backward-compatible with v1)."""
    rig_id = validate_rig_id(target.rig_id)
    now_utc = now_utc or dt.datetime.now(dt.timezone.utc)
    now_ts = now_utc.timestamp()
    warnings: list[str] = []
    security_warnings: list[str] = []

    sec = parse_sections(host_raw)
    host_name = sec.get("HOSTNAME", "").splitlines()[0].strip() if sec.get("HOSTNAME") else rig_id
    lan_ip_raw = sec.get("LANIP", "").splitlines()[0].strip() if sec.get("LANIP") else ""
    lan_ip = lan_ip_raw or None
    cpu_model_raw = sec.get("CPUMODEL", "").splitlines()[0].strip() if sec.get("CPUMODEL") else ""
    cpu_model = cpu_model_raw or None
    units = parse_units(sec.get("UNITS", ""))

    empty_unit: dict[str, Any] = {
        "active": False,
        "enabled": False,
        "threads": None,
        "pool_transport": "unknown",
        "payout_address": None,
        "no_listen": False,
        "uptime_secs": None,
    }
    solo_u = units.get("scruple-miner") or units.get("scruple-solo-night") or dict(empty_unit)
    for u_name in ("scruple-miner", "scruple-solo-night"):
        cand = units.get(u_name)
        if cand and cand.get("active"):
            solo_u = cand
            break
    pool_u = units.get("scruple-pool-miner") or dict(empty_unit)
    node_u = units.get("scruple-node") or dict(empty_unit)

    try:
        local_hour = int(sec.get("TIME_LOCAL", "").strip())
    except ValueError:
        local_hour = now_utc.astimezone().hour
        warnings.append("local_hour_parse_failed")

    w_start = int(target.window_start_hour)
    w_end = int(target.window_end_hour)
    if w_start == 0 and w_end == 24:
        in_window = True
        window_hours = 24
    elif w_start < w_end:
        in_window = w_start <= local_hour < w_end
        window_hours = w_end - w_start
    else:
        in_window = local_hour >= w_start or local_hour < w_end
        window_hours = (24 - w_start) + w_end

    mem = parse_meminfo(sec.get("MEMINFO", ""))
    governor, gov_uniform = parse_governors(sec.get("GOVERNORS", ""))
    hw = parse_hwmon(sec.get("HWMON", ""))
    rapl_raw = sec.get("RAPL", "")
    direct_watts, direct_src = parse_direct_watts(rapl_raw)
    rapl_watts = parse_rapl(rapl_raw)
    if direct_watts is not None:
        power_watts: float | None = direct_watts
        power_source: str | None = direct_src
    elif rapl_watts is not None:
        power_watts = rapl_watts
        power_source = "rapl"
    else:
        power_watts = target.rated_tdp_watts
        power_source = "rated_tdp" if target.rated_tdp_watts else None

    host_os = (sec.get("HOST_OS", "").splitlines()[0].strip().lower() if sec.get("HOST_OS") else "linux") or "linux"

    cpu_mhz_avg: float | None = None
    if sec.get("CPUMHZ"):
        try:
            cpu_mhz_avg = float(sec["CPUMHZ"].splitlines()[0].strip())
        except ValueError:
            warnings.append("cpu_mhz_parse_failed")

    loadavg_1m: float | None = None
    if sec.get("LOADAVG"):
        try:
            loadavg_1m = float(sec["LOADAVG"].split()[0])
        except (ValueError, IndexError):
            warnings.append("loadavg_parse_failed")

    regression_reasons: list[str] = []
    if host_os == "linux":
        if target.expected_hugepages > 0:
            hp_tot = mem["hugepages_total"]
            if hp_tot is None or hp_tot < target.expected_hugepages:
                regression_reasons.append(f"hugepages={hp_tot}<{target.expected_hugepages}")
        if target.expected_governor:
            if governor != target.expected_governor or not gov_uniform:
                regression_reasons.append(f"governor={governor}")
    config_regression = len(regression_reasons) > 0

    solo_parsed = parse_solo_journal(sec.get("SOLO_JOURNAL", ""), now_ts)
    pool_parsed = parse_pool_journal(sec.get("POOL_JOURNAL", ""), now_ts)

    solo_hr = solo_parsed["hashrate_hps"] if solo_u["active"] else 0.0
    if solo_u["active"] and solo_hr is None:
        warnings.append("solo_active_no_hashrate_line")

    pool_hr = pool_parsed["hashrate_hps"] if pool_u["active"] else 0.0
    if pool_u["active"] and pool_hr is None:
        warnings.append("pool_active_no_hashrate_line")

    if solo_u["active"] and pool_u["active"]:
        mode = "xsl"
    elif solo_u["active"]:
        mode = "xsl-solo"
    elif pool_u["active"]:
        mode = "xsl-pool"
    else:
        mode = "off"

    mining_active = bool(solo_u["active"] or pool_u["active"])
    if in_window and mining_active:
        window_state = "active"
    elif not in_window and not mining_active:
        window_state = "off-schedule"
    elif not in_window and mining_active:
        window_state = "manual-override"
    else:
        window_state = "stopped-in-window"

    node = node_snap if (isinstance(node_snap, dict) and node_snap.get("ok")) else {"ok": False}
    if not node.get("ok"):
        warnings.append("node_rpc_unavailable")

    pool_api = cherry_pick_pool_stats(pool_raw)
    if target.external_apis and not pool_api.get("ok"):
        warnings.append("pool_api_unavailable")

    fallback_pool_name = urlparse(target.pool_api_url).hostname if target.pool_api_url else None
    pool_miner = cherry_pick_pool_miner(
        pool_miner_raw,
        pool_name=pool_api.get("pool_name") or fallback_pool_name,
        now_ts=now_ts,
    )
    sched_str = "24/7" if (w_start == 0 and w_end == 24) else f"{w_start:02d}:00–{w_end:02d}:00"

    # Build workers inventory & transport posture
    workers: list[dict[str, Any]] = []
    if solo_u["active"] or solo_u["enabled"]:
        workers.append(
            {
                "worker_id": f"{rig_id}/solo",
                "mode": "solo",
                "active": bool(solo_u["active"]),
                "enabled": bool(solo_u["enabled"]),
                "hashrate_hps": solo_hr,
                "threads": solo_u.get("threads"),
                "accepted": None,
                "rejected": None,
                "blocks_found": solo_parsed["blocks_found"] if solo_u["active"] else 0,
                "total_hashes": solo_parsed["total_hashes"] if solo_u["active"] else None,
                "pending_grains": None,
                "pending_xsl": None,
                "template_source": "own-node",
                "transport": "local-rpc",
                "uptime_secs": solo_u.get("uptime_secs") if solo_u["active"] else None,
                "sample_age_secs": solo_parsed["sample_age_secs"] if solo_u["active"] else None,
                "schedule": sched_str,
            }
        )
    if pool_u["active"] or pool_u["enabled"]:
        pool_transport = pool_u.get("pool_transport", "unknown")
        if pool_u["active"] and pool_transport == "ws":
            security_warnings.append("plaintext_pool_ws")
        workers.append(
            {
                "worker_id": f"{rig_id}/pool",
                "mode": "pool",
                "active": bool(pool_u["active"]),
                "enabled": bool(pool_u["enabled"]),
                "hashrate_hps": pool_hr,
                "threads": pool_u.get("threads"),
                "accepted": pool_parsed["accepted"] if pool_u["active"] else None,
                "rejected": pool_parsed["rejected"] if pool_u["active"] else None,
                "blocks_found": pool_parsed["blocks"] if pool_u["active"] else 0,
                "total_hashes": None,
                "pending_grains": pool_parsed["pending_grains"] if pool_u["active"] else None,
                "pending_xsl": pool_parsed["pending_xsl"] if pool_u["active"] else None,
                "template_source": "pool-assigned",
                "transport": pool_transport,
                "uptime_secs": pool_u.get("uptime_secs") if pool_u["active"] else None,
                "sample_age_secs": pool_parsed["sample_age_secs"] if pool_u["active"] else None,
                "schedule": sched_str,
            }
        )
    workers.extend(_pool_api_workers(pool_miner))
    workers.extend(_extra_pool_workers(extra_pools or [], target.watch_only_addresses))

    # Node security & lag checks
    node_present = "scruple-node" in units and (node_u["active"] or node_u["enabled"])
    node_posture = {
        "outbound_only": bool(node_u.get("no_listen")) if node_present else None,
        "rpc_loopback": target.rpc_url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]")),
    }
    if node.get("ok"):
        if int(node.get("clock_skew_warnings") or 0) > 0:
            security_warnings.append("clock_skew")
        if int(node.get("dsproof_count") or 0) > 0:
            security_warnings.append("dsproof_detected")
        if pool_api.get("ok") and pool_api.get("height") is not None and node.get("height") is not None:
            if int(pool_api["height"]) - int(node["height"]) >= 2:
                security_warnings.append("node_lag")

    if (solo_u["active"] and solo_hr is None) or (pool_u["active"] and pool_hr is None):
        total_hr: float | None = None
    else:
        total_hr = round((solo_hr or 0.0) + (pool_hr or 0.0), 2)

    net_hps = node.get("network_hashrate_hps") or pool_api.get("network_hashrate_hps")
    block_time = float(pool_api.get("target_block_time_secs") or 300.0)
    reward_xsl = float(
        node.get("block_reward_grains") or pool_api.get("block_reward_grains") or GRAINS_PER_XSL
    ) / GRAINS_PER_XSL

    net_share_pct: float | None = None
    expected_xsl_day_24h: float | None = None
    expected_xsl_day_window: float | None = None
    solo_expected_hours: float | None = None
    if total_hr is not None and net_hps and float(net_hps) > 0:
        share = total_hr / float(net_hps)
        net_share_pct = round(share * 100.0, 6)
        blocks_per_day = 86400.0 / block_time
        expected_xsl_day_24h = round(share * blocks_per_day * reward_xsl, 6)
        expected_xsl_day_window = round(expected_xsl_day_24h * (window_hours / 24.0), 6)
        if total_hr > 0:
            solo_expected_hours = round((float(net_hps) * block_time) / (total_hr * 3600.0), 2)

    rate_sats: float | None = None
    if isinstance(rate_raw, dict):
        val: Any = rate_raw
        for part in target.rate_json_key.split("."):
            val = val.get(part) if isinstance(val, dict) else None
        try:
            if val is not None and float(val) > 0:
                rate_sats = float(val)
        except (TypeError, ValueError):
            rate_sats = None

    expected_sats_day = (
        round(expected_xsl_day_window * rate_sats, 1)
        if rate_sats is not None and expected_xsl_day_window is not None
        else None
    )

    hashes_per_watt = (
        round(total_hr / power_watts, 2)
        if total_hr is not None and power_watts and power_watts > 0
        else None
    )

    solo_bf = solo_parsed["blocks_found"] if solo_u["active"] else None
    pool_bf = pool_parsed["blocks"] if pool_u["active"] else None
    blocks_found_total = (
        (solo_bf or 0) + (pool_bf or 0)
        if (solo_bf is not None or pool_bf is not None)
        else (0 if not mining_active else None)
    )

    kwh_day_est = (
        round((float(power_watts) * float(window_hours)) / 1000.0, 3)
        if power_watts and float(power_watts) > 0
        else None
    )
    uptimes = [
        int(u["uptime_secs"])
        for u in (solo_u, pool_u)
        if u.get("active") and u.get("uptime_secs") is not None
    ]
    uptime_secs = max(uptimes) if uptimes else None

    raw_payout = (
        (target.watch_only_addresses[0] if target.watch_only_addresses else None)
        or solo_u.get("payout_address")
        or pool_u.get("payout_address")
    )
    payout_address = (
        (mask_address(raw_payout) if target.mask_addresses else raw_payout.strip())
        if isinstance(raw_payout, str) and raw_payout.strip()
        else None
    )
    rpc_endpoint = urlparse(target.rpc_url).netloc if target.rpc_url else None

    return {
        "schema_version": SCHEMA_VERSION,
        "rig_id": rig_id,
        "collector_transport": target.transport,
        "collected_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": host_name,
        "lan_ip": lan_ip,
        "node_rpc_endpoint": rpc_endpoint,
        "payout_address": payout_address,
        "uptime_secs": uptime_secs,
        "reachable": True,
        "window": {
            "local_hour": local_hour,
            "start_hour": w_start,
            "end_hour": w_end,
            "in_window": in_window,
            "window_hours": window_hours,
            "state": window_state,
        },
        "host_health": {
            "host_os": host_os,
            "cpu_model": cpu_model,
            "hugepages_total": mem["hugepages_total"],
            "hugepages_free": mem["hugepages_free"],
            "expected_hugepages": target.expected_hugepages,
            "mem_total_mib": mem["mem_total_mib"],
            "mem_used_mib": mem["mem_used_mib"],
            "governor": governor,
            "governors_uniform": gov_uniform,
            "cpu_mhz_avg": cpu_mhz_avg,
            "loadavg_1m": loadavg_1m,
            "temp_c": hw["temp_c"],
            "tctl_c": hw["tctl_c"],
            "tccd_c": hw["tccd_c"],
            "temp_sensor": hw["temp_sensor"],
            "fan_rpm": hw["fan_rpm"],
            "config_regression": config_regression,
            "config_regression_reasons": regression_reasons,
        },
        "power": {
            "watts": power_watts,
            "source": power_source,
            "hashes_per_watt": hashes_per_watt,
            "kwh_day_est": kwh_day_est,
        },
        "miners": {
            "mode": mode,
            "solo": {
                "active": bool(solo_u["active"]),
                "enabled": bool(solo_u["enabled"]),
                "hashrate_hps": solo_hr,
                "threads": solo_u.get("threads"),
                "height": solo_parsed["height"] if solo_u["active"] else None,
                "total_hashes": solo_parsed["total_hashes"] if solo_u["active"] else None,
                "blocks_found": solo_bf,
                "uptime_secs": solo_u.get("uptime_secs") if solo_u["active"] else None,
                "sample_age_secs": solo_parsed["sample_age_secs"] if solo_u["active"] else None,
            },
            "pool": {
                "active": bool(pool_u["active"]),
                "enabled": bool(pool_u["enabled"]),
                "conn": pool_parsed["conn"] if pool_u["active"] else None,
                "hashrate_hps": pool_hr,
                "threads": pool_u.get("threads"),
                "accepted": pool_parsed["accepted"] if pool_u["active"] else None,
                "rejected": pool_parsed["rejected"] if pool_u["active"] else None,
                "blocks": pool_bf,
                "pending_grains": pool_parsed["pending_grains"] if pool_u["active"] else None,
                "pending_xsl": pool_parsed["pending_xsl"] if pool_u["active"] else None,
                "uptime_secs": pool_u.get("uptime_secs") if pool_u["active"] else None,
                "sample_age_secs": pool_parsed["sample_age_secs"] if pool_u["active"] else None,
            },
        },
        "workers": workers,
        "node": node,
        "node_posture": node_posture,
        "pool_api": pool_api,
        "pool_miner": pool_miner,
        "pool_blocks": pool_blocks or [],
        "solo_coinbases": solo_coinbases or [],
        "watch_only": watch_only or {"ok": False, "configured": False},
        "recent_logs": _scrub_log_lines(sec),
        "security_warnings": security_warnings,
        "derived": {
            "total_hashrate_hps": total_hr,
            "net_share_pct": net_share_pct,
            "expected_xsl_day_window": expected_xsl_day_window,
            "expected_xsl_day_24h": expected_xsl_day_24h,
            "expected_sats_day": expected_sats_day,
            "solo_expected_hours_per_block": solo_expected_hours,
            "hashes_per_watt": hashes_per_watt,
            "mining_active": mining_active,
            "blocks_found_total": blocks_found_total,
        },
        "parse_warnings": warnings,
    }


def build_pool_only_record(
    *,
    target: CollectorTarget,
    node_snap: dict[str, Any] | None = None,
    watch_only: dict[str, Any] | None = None,
    pool_raw: dict[str, Any] | None = None,
    pool_miner_raw: dict[str, Any] | None = None,
    pool_blocks: list[dict[str, Any]] | None = None,
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    """Assemble a JSONL v2 telemetry record in `pool-only` mode (with optional local node RPC)."""
    rig_id = validate_rig_id(target.rig_id)
    now_utc = now_utc or dt.datetime.now(dt.timezone.utc)
    warnings: list[str] = []

    w_start = int(target.window_start_hour)
    w_end = int(target.window_end_hour)
    local_hour = now_utc.astimezone().hour
    if w_start == 0 and w_end == 24:
        in_window = True
        window_hours = 24
    elif w_start < w_end:
        in_window = w_start <= local_hour < w_end
        window_hours = w_end - w_start
    else:
        in_window = local_hour >= w_start or local_hour < w_end
        window_hours = (24 - w_start) + w_end

    pool_api = cherry_pick_pool_stats(pool_raw)
    if target.external_apis and not pool_api.get("ok"):
        warnings.append("pool_api_unavailable")

    fallback_pool_name = urlparse(target.pool_api_url).hostname if target.pool_api_url else None
    pool_miner = cherry_pick_pool_miner(
        pool_miner_raw,
        pool_name=pool_api.get("pool_name") or fallback_pool_name,
        now_ts=now_utc.timestamp(),
    )
    pm_pool_name = pool_miner.get("pool_name") or pool_api.get("pool_name") or "scruple-pool"
    workers = _pool_api_workers(pool_miner)
    if not pool_miner.get("ok") and target.watch_only_addresses:
        warnings.append("pool_miner_unavailable")

    pm_hps = float(pool_miner.get("total_hashrate_hps") or 0.0) if pool_miner.get("ok") else 0.0
    mining_active = bool(pool_miner.get("ok") and int(pool_miner.get("active_worker_count") or 0) > 0)
    uptimes = [
        int(w["uptime_secs"])
        for w in workers
        if w.get("uptime_secs") is not None
    ]
    uptime_secs = max(uptimes) if uptimes else None

    power_watts = target.rated_tdp_watts
    power_source = "rated_tdp" if power_watts else None
    hashes_per_watt = (
        round(pm_hps / power_watts, 2)
        if pm_hps > 0 and power_watts and power_watts > 0
        else None
    )
    kwh_day_est = (
        round((float(power_watts) * float(window_hours)) / 1000.0, 3)
        if power_watts and float(power_watts) > 0
        else None
    )

    node = node_snap if (isinstance(node_snap, dict) and node_snap.get("ok")) else {"ok": False}
    wo = (
        watch_only
        if (isinstance(watch_only, dict) and watch_only.get("ok"))
        else {"ok": False, "configured": bool(target.watch_only_addresses)}
    )
    rpc_endpoint = urlparse(target.rpc_url).netloc if (node.get("ok") and target.rpc_url) else None
    node_posture = (
        {
            "outbound_only": None,
            "rpc_loopback": target.rpc_url.startswith(
                ("http://127.0.0.1", "http://localhost", "http://[::1]")
            ),
        }
        if node.get("ok")
        else {"outbound_only": None, "rpc_loopback": None}
    )

    net_hps = node.get("network_hashrate_hps") or pool_api.get("network_hashrate_hps")
    block_time = float(pool_api.get("target_block_time_secs") or 300.0)
    reward_xsl = float(
        node.get("block_reward_grains") or pool_api.get("block_reward_grains") or GRAINS_PER_XSL
    ) / GRAINS_PER_XSL
    net_share_pct: float | None = None
    expected_xsl_day_24h: float | None = None
    expected_xsl_day_window: float | None = None
    if pm_hps > 0 and net_hps and float(net_hps) > 0:
        share = pm_hps / float(net_hps)
        net_share_pct = round(share * 100.0, 6)
        expected_xsl_day_24h = round(share * (86400.0 / block_time) * reward_xsl, 6)
        expected_xsl_day_window = round(expected_xsl_day_24h * (window_hours / 24.0), 6)

    raw_payout = target.watch_only_addresses[0] if target.watch_only_addresses else None
    payout_address = (
        (mask_address(raw_payout) if target.mask_addresses else raw_payout.strip())
        if isinstance(raw_payout, str) and raw_payout.strip()
        else None
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "rig_id": rig_id,
        "collector_transport": "pool-only",
        "collected_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": rig_id,
        "lan_ip": None,
        "node_rpc_endpoint": rpc_endpoint,
        "payout_address": payout_address,
        "uptime_secs": uptime_secs,
        "reachable": True,
        "window": {
            "local_hour": local_hour,
            "start_hour": w_start,
            "end_hour": w_end,
            "in_window": in_window,
            "window_hours": window_hours,
            "state": "active" if mining_active else ("off-schedule" if not in_window else "idle"),
        },
        "host_health": {
            "config_regression": False,
            "config_regression_reasons": [],
        },
        "power": {
            "watts": power_watts,
            "source": power_source,
            "hashes_per_watt": hashes_per_watt,
            "kwh_day_est": kwh_day_est,
        },
        "miners": {
            "mode": "xsl-pool" if mining_active else "off",
            "solo": {"active": False, "enabled": False, "hashrate_hps": 0.0},
            "pool": {
                "active": mining_active,
                "enabled": True,
                "conn": mining_active,
                "hashrate_hps": round(pm_hps, 2),
                "accepted": pool_miner.get("accepted_shares") if pool_miner.get("ok") else None,
                "rejected": pool_miner.get("rejected_shares") if pool_miner.get("ok") else None,
                "blocks": pool_miner.get("blocks_found") if pool_miner.get("ok") else 0,
                "pending_grains": pool_miner.get("pending_grains") if pool_miner.get("ok") else None,
                "pending_xsl": pool_miner.get("pending_xsl") if pool_miner.get("ok") else None,
            },
        },
        "workers": workers,
        "node": node,
        "node_posture": node_posture,
        "pool_api": pool_api,
        "pool_miner": pool_miner,
        "pool_blocks": pool_blocks or [],
        "watch_only": wo,
        "security_warnings": [],
        "derived": {
            "total_hashrate_hps": round(pm_hps, 2),
            "net_share_pct": net_share_pct,
            "expected_xsl_day_window": expected_xsl_day_window,
            "expected_xsl_day_24h": expected_xsl_day_24h,
            "expected_sats_day": None,
            "solo_expected_hours_per_block": None,
            "hashes_per_watt": hashes_per_watt,
            "mining_active": mining_active,
            "blocks_found_total": int(pool_miner.get("blocks_found") or 0) if pool_miner.get("ok") else 0,
        },
        "parse_warnings": warnings,
    }


def append_jsonl(log_dir: Path, record: dict[str, Any]) -> Path:
    rig_id = validate_rig_id(str(record.get("rig_id") or "local"))
    log_dir.mkdir(parents=True, exist_ok=True)
    day = str(record["collected_at"])[:10].replace("-", "")
    target = log_dir / f"{rig_id}-{day}.jsonl"
    line = json.dumps(record, separators=(",", ":"), sort_keys=False)
    from . import logcrypt  # local import to avoid cycle at module load
    key = logcrypt.load_key(log_dir)
    if key is not None:
        line = logcrypt.encrypt_line(line, key)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
    return target


def collect_once(
    target: CollectorTarget, fixture_dir: Path | None = None
) -> dict[str, Any]:
    """Collect a single telemetry snapshot from host + node RPC + optional opt-in APIs."""
    validate_rig_id(target.rig_id)
    if target.transport == "pool-only":
        node_snap_po: dict[str, Any] | None = None
        watch_only_po: dict[str, Any] | None = None
        if fixture_dir is not None:
            node_p = fixture_dir / "node_snapshot.json"
            node_snap_po = json.loads(node_p.read_text(encoding="utf-8")) if node_p.exists() else None
            wo_p = fixture_dir / "watch_only.json"
            watch_only_po = json.loads(wo_p.read_text(encoding="utf-8")) if wo_p.exists() else None
            pool_p = fixture_dir / "pool_stats.json"
            pool_raw = json.loads(pool_p.read_text(encoding="utf-8")) if pool_p.exists() else None
            pm_p = fixture_dir / "pool_miner.json"
            pool_miner_raw = json.loads(pm_p.read_text(encoding="utf-8")) if pm_p.exists() else None
        else:
            if target.rpc_url:
                local_data_dir = target.node_data_dir
                if local_data_dir is None and target.rpc_cookie_file is None:
                    local_data_dir = detect_local_node_data_dir()
                if local_data_dir is not None or target.rpc_cookie_file is not None:
                    try:
                        rpc = ScrupleRpcClient(
                            rpc_url=target.rpc_url,
                            data_dir=local_data_dir,
                            cookie_file=target.rpc_cookie_file,
                            timeout=min(10, target.timeout),
                        )
                        node_snap_po = fetch_node_snapshot(rpc)
                        if target.watch_only_addresses:
                            watch_only_po = fetch_watch_only_snapshot(
                                rpc,
                                addresses=target.watch_only_addresses,
                                chain_height=node_snap_po.get("height"),
                                coinbase_maturity=int(node_snap_po.get("coinbase_maturity") or 24),
                                mask=target.mask_addresses,
                                extra_addresses=target.richlist_addresses,
                            )
                    except Exception:
                        node_snap_po = None
                        watch_only_po = None
            pool_raw = fetch_json(target.pool_api_url, timeout=target.timeout) if target.pool_api_url else None
            pool_miner_raw = fetch_pool_miner_merged(
                target.pool_api_url, target.watch_only_addresses, target.timeout
            )
        pool_blocks_po = fetch_pool_blocks(target.pool_api_url, timeout=min(8, target.timeout)) if (target.external_apis and target.pool_api_url and fixture_dir is None) else []
        return build_pool_only_record(
            target=target,
            node_snap=node_snap_po,
            watch_only=watch_only_po,
            pool_raw=pool_raw,
            pool_miner_raw=pool_miner_raw,
            pool_blocks=pool_blocks_po,
        )

    if fixture_dir is not None:
        host_raw = (fixture_dir / "host_output.txt").read_text(encoding="utf-8")
        node_p = fixture_dir / "node_snapshot.json"
        node_snap = json.loads(node_p.read_text(encoding="utf-8")) if node_p.exists() else None
        wo_p = fixture_dir / "watch_only.json"
        watch_only = json.loads(wo_p.read_text(encoding="utf-8")) if wo_p.exists() else None
        pool_p = fixture_dir / "pool_stats.json"
        pool_raw = (
            json.loads(pool_p.read_text(encoding="utf-8"))
            if (target.external_apis and pool_p.exists())
            else None
        )
        pm_p = fixture_dir / "pool_miner.json"
        pool_miner_raw = (
            json.loads(pm_p.read_text(encoding="utf-8"))
            if (target.external_apis and target.pool_miner_api_enabled and pm_p.exists())
            else None
        )
        rate_p = fixture_dir / "rate.json"
        rate_raw = (
            json.loads(rate_p.read_text(encoding="utf-8"))
            if (target.external_apis and target.rate_url and rate_p.exists())
            else None
        )
        return build_record(
            target=target,
            host_raw=host_raw,
            node_snap=node_snap,
            watch_only=watch_only,
            pool_raw=pool_raw,
            pool_miner_raw=pool_miner_raw,
            rate_raw=rate_raw,
        )

    host_raw = run_host_collect(target)
    node_snap: dict[str, Any] | None = None
    watch_only: dict[str, Any] | None = None
    if target.rpc_url:
        try:
            if target.transport == "ssh":
                node_snap, watch_only = fetch_ssh_rpc_snapshots(target)
            else:
                local_data_dir = target.node_data_dir
                if local_data_dir is None and target.rpc_cookie_file is None:
                    local_data_dir = detect_local_node_data_dir()
                rpc = ScrupleRpcClient(
                    rpc_url=target.rpc_url,
                    data_dir=local_data_dir,
                    cookie_file=target.rpc_cookie_file,
                    timeout=min(10, target.timeout),
                )
                node_snap = fetch_node_snapshot(rpc)
                if target.watch_only_addresses:
                    watch_only = fetch_watch_only_snapshot(
                        rpc,
                        addresses=target.watch_only_addresses,
                        chain_height=node_snap.get("height"),
                        coinbase_maturity=int(node_snap.get("coinbase_maturity") or 24),
                        mask=target.mask_addresses,
                        extra_addresses=target.richlist_addresses,
                    )
        except Exception:
            node_snap = None

    pool_raw = (
        fetch_json(target.pool_api_url, timeout=target.timeout)
        if target.external_apis and target.pool_api_url
        else None
    )
    pool_miner_raw: dict[str, Any] | None = None
    if (
        target.external_apis
        and target.pool_miner_api_enabled
        and target.pool_api_url
        and target.watch_only_addresses
    ):
        pool_miner_raw = fetch_pool_miner_merged(
            target.pool_api_url, target.watch_only_addresses, target.timeout
        )
    rate_raw = (
        fetch_json(target.rate_url, timeout=target.timeout)
        if target.external_apis and target.rate_url
        else None
    )
    extra_pools: list[dict[str, Any]] = []
    if target.external_apis and target.extra_pool_urls:
        for extra_url in target.extra_pool_urls:
            try:
                raw_stats = fetch_json(extra_url, timeout=target.timeout)
            except Exception:
                raw_stats = None
            miners: list[dict[str, Any]] = []
            for addr in target.watch_only_addresses or []:
                murl = pool_miner_api_url(extra_url, addr)
                if not murl:
                    continue
                try:
                    mraw = fetch_json(murl, timeout=target.timeout)
                except Exception:
                    mraw = None
                if isinstance(mraw, dict) and mraw.get("found"):
                    miners.append(mraw)
            if isinstance(raw_stats, dict) or miners:
                extra_pools.append(
                    {"stats": raw_stats if isinstance(raw_stats, dict) else None, "miners": miners}
                )

    solo_cb_live: list[dict[str, Any]] = []
    try:
        solo_cb_live = _build_solo_coinbase_ledger(target, watch_only)
    except Exception:
        solo_cb_live = []

    pool_blocks_live: list[dict[str, Any]] = []
    if target.external_apis and target.pool_api_url:
        pool_blocks_live = fetch_pool_blocks(target.pool_api_url, timeout=min(8, target.timeout))

    return build_record(
        target=target,
        host_raw=host_raw,
        node_snap=node_snap,
        watch_only=watch_only,
        pool_raw=pool_raw,
        pool_miner_raw=pool_miner_raw,
        rate_raw=rate_raw,
        extra_pools=extra_pools,
        pool_blocks=pool_blocks_live,
        solo_coinbases=solo_cb_live,
    )


def _work_int_from_header(h: dict[str, Any]) -> int | None:
    w = h.get("work")
    try:
        if isinstance(w, int):
            return w if w > 0 else None
        if isinstance(w, str) and w:
            v = int(w, 16)
            return v if v > 0 else None
    except (TypeError, ValueError):
        pass
    bits = h.get("target_bits")
    try:
        v = int(str(bits), 16)
        exp = (v >> 24) & 0xFF
        mant = v & 0xFFFFFF
        if mant > 0:
            val = int(round((2 ** (256 - 8 * (exp - 3))) / mant))
            return val if val > 0 else None
    except (TypeError, ValueError):
        pass
    return None


def sync_push_net_headers(target: CollectorTarget, cfg: Any) -> dict[str, Any]:
    """Cache full node headers locally and push to server's /api/v1/ingest/net-headers sidecar.

    Pushes last 120 headers every >= 180s (marker mtime), and full header set in 2,000-row
    chunks every >= 6h (or when marker missing). Server merges by height, so pushes are idempotent.
    """
    import time as _t

    push_url = (getattr(cfg, "collector_push_url", "") or "").strip()
    token = getattr(cfg, "collector_push_token", "") or ""
    if not push_url or len(token) < 32:
        return {"ok": False, "skipped": "no push configured"}
    marker_dir = Path(target.log_dir).parent if target.log_dir else Path("data")
    cache_file = marker_dir / "net_headers_cache.json"
    full_marker = marker_dir / ".net_headers_full_push"
    inc_marker = marker_dir / ".net_headers_inc_push"

    now_ts = _t.time()
    try:
        if inc_marker.is_file() and (now_ts - inc_marker.stat().st_mtime) < 180.0:
            return {"ok": True, "skipped": "throttled"}
    except OSError:
        pass

    # load local header cache {height: [ts, work]}
    local_map: dict[int, list[int]] = {}
    try:
        if cache_file.is_file():
            raw = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, list) and len(v) == 2:
                        local_map[int(k)] = [int(v[0]), int(v[1])]
    except Exception:
        local_map = {}

    # query latest tip height + fetch missing tail over SSH
    local_max = max(local_map) if local_map else 0
    fetch_from = local_max + 1 if local_max > 0 else 1
    need_full_fetch = local_max == 0
    # fetch in batches up to 12 batches of 2000 per run (24k headers covers full chain easily)
    batches = 0
    tip_h = local_max
    while batches < 12:
        cfg_payload = {
            "rpc_url": (target.rpc_url or "http://127.0.0.1:18332").strip().rstrip("/"),
            "data_dir": str(target.node_data_dir) if target.node_data_dir else "",
            "cookie_file": str(target.rpc_cookie_file) if target.rpc_cookie_file else "",
            "addr_hashes": [],
            "hdr_from_height": int(fetch_from),
            "hdr_count": 2000,
            "timeout": min(15, target.timeout or 15),
        }
        got_n = 0
        got_info = False
        if target.transport == "ssh" and target.ssh_host:
            script = _REMOTE_RPC_SCRIPT.replace("__CFG_JSON_STR__", json.dumps(json.dumps(cfg_payload)))
            raw = json.loads(_run_ssh_stdin(target.ssh_host, script, ["python3", "-"], max(20, target.timeout)).strip())
            info_h = raw.get("info") or {}
            tip_h = int(info_h.get("height") or tip_h)
            got_info = True
            for h in (raw.get("headers") or []):
                if not isinstance(h, dict) or h.get("height") is None or h.get("timestamp") is None:
                    continue
                w = _work_int_from_header(h)
                if w:
                    hh = int(h["height"])
                    local_map[hh] = [int(h["timestamp"]), int(w)]
                    got_n += 1
                    fetch_from = max(fetch_from, hh + 1)
        else:
            ddir = target.node_data_dir or detect_local_node_data_dir()
            cli = ScrupleRpcClient(rpc_url=target.rpc_url, data_dir=ddir, cookie_file=target.rpc_cookie_file, timeout=min(15, target.timeout or 15))
            info = cli.call("info")
            tip_h = int(info.get("height") or tip_h)
            got_info = True
            res = cli.call("get_headers", {"from_height": int(fetch_from), "count": 2000})
            hs = (res or {}).get("headers") if isinstance(res, dict) else None
            for h in (hs or []):
                if not isinstance(h, dict) or h.get("height") is None or h.get("timestamp") is None:
                    continue
                w = _work_int_from_header(h)
                if w:
                    hh = int(h["height"])
                    local_map[hh] = [int(h["timestamp"]), int(w)]
                    got_n += 1
                    fetch_from = max(fetch_from, hh + 1)
        batches += 1
        if not got_info or got_n == 0 or fetch_from > tip_h:
            break
        # loop continues until caught up to tip
        if fetch_from <= tip_h and got_n < 1900 and batches >= 1:
            break

    # prune local map to last 30,000 heights
    if len(local_map) > 30000:
        keep = sorted(local_map)[-30000:]
        local_map = {k: local_map[k] for k in keep}
    try:
        marker_dir.mkdir(parents=True, exist_ok=True)
        tmp_c = cache_file.with_name(cache_file.name + f".{os.getpid()}.tmp")
        tmp_c.write_text(json.dumps(local_map, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp_c, cache_file)
    except OSError:
        pass

    priv_url = push_url
    if priv_url.endswith("/api/v1/ingest"):
        priv_url = priv_url[: -len("/api/v1/ingest")] + "/api/v1/ingest/net-headers"
    elif "/api/v1/ingest" in priv_url:
        priv_url = priv_url.replace("/api/v1/ingest", "/api/v1/ingest/net-headers")
    else:
        priv_url = priv_url.rstrip("/") + "/api/v1/ingest/net-headers"

    do_full = True
    try:
        do_full = (not full_marker.is_file()) or (now_ts - full_marker.stat().st_mtime) >= 21600.0
    except OSError:
        do_full = True

    sorted_hs = sorted(local_map.items())
    pushed = 0
    if do_full:
        for i in range(0, len(sorted_hs), 2000):
            chunk = [[h, v[0], v[1]] for h, v in sorted_hs[i:i + 2000]]
            push_record({"schema": "net_headers_v1", "headers": chunk}, push_url=priv_url, rig_id=target.rig_id, token=token,
                        timeout=20, allow_insecure_http=bool(getattr(cfg, "collector_allow_insecure_http_push", False)), log_key=None)
            pushed += len(chunk)
        try:
            full_marker.touch()
        except OSError:
            pass
    else:
        chunk = [[h, v[0], v[1]] for h, v in sorted_hs[-120:]]
        push_record({"schema": "net_headers_v1", "headers": chunk}, push_url=priv_url, rig_id=target.rig_id, token=token,
                    timeout=15, allow_insecure_http=bool(getattr(cfg, "collector_allow_insecure_http_push", False)), log_key=None)
        pushed = len(chunk)
    try:
        inc_marker.touch()
    except OSError:
        pass
    return {"ok": True, "pushed": pushed, "full": do_full, "total_cached": len(local_map), "tip_h": tip_h}


def push_record(
    record: dict[str, Any],
    push_url: str,
    rig_id: str,
    token: str,
    timeout: int = 10,
    allow_insecure_http: bool = False,
    log_key: str | None = None,
) -> dict[str, Any]:
    """Sign and push a telemetry record to a remote ScrupleOS ingest endpoint."""
    clean_rig = validate_rig_id(rig_id)
    clean_url = push_url.strip()
    parsed = urlparse(clean_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http":
        if host not in ("127.0.0.1", "localhost", "::1") and not allow_insecure_http:
            raise ValueError("Refusing plaintext HTTP push to non-loopback host")
    else:
        raise ValueError(f"Unsupported push_url scheme: {parsed.scheme!r}")

    if not token or len(token) < 32:
        raise ValueError("push token must be at least 32 characters")

    body = json.dumps(record, separators=(",", ":"), sort_keys=False).encode("utf-8")
    ts = int(time.time())
    nonce = secrets.token_hex(16)
    sig = sign_ingest_payload(clean_rig, ts, nonce, body, token)

    req = urllib.request.Request(
        clean_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "X-Scruple-Rig": clean_rig,
            "X-Scruple-Timestamp": str(ts),
            "X-Scruple-Nonce": nonce,
            "X-Scruple-Signature": sig,
            **({"X-Scruple-Log-Key": log_key} if log_key else {}),
        },
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Ingest push returned HTTP {resp.status}")
            raw_bytes = _read_bounded_http_body(resp, MAX_INGEST_RESPONSE_BYTES)
            return json.loads(raw_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Ingest push failed with HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Ingest push failed: {exc}") from None

